//! The "phone" of the WireGuard tests: a second WireGuard endpoint in the test process,
//! made from the profile a real device would scan. Loopback UDP only.
//!
//! [`Link`] is the WireGuard half: it sends and receives whole IP packets. [`Phone`] is a
//! link with a TCP/IP stack of its own on top: it opens TCP connections to any address, as
//! an app on the device does. [`Shim`] is a bad network between the two endpoints.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
use tokio::net::UdpSocket;


/// A peer profile, read back from its text as a WireGuard app reads it.
#[derive(Clone)]
pub struct Profile {
    pub private_key: [u8; 32],
    pub address: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub server_public: [u8; 32],
    pub endpoint: SocketAddr,
    pub allowed_ips: String,
    pub keepalive: u16,
}

fn key(text: &str) -> [u8; 32] {
    BASE64.decode(text.trim()).expect("a key that is not base64").try_into().expect("a key that is not 32 bytes")
}

impl Profile {
    /// Panics on anything a profile must not be: an unknown section or key, a missing one.
    pub fn parse(text: &str) -> Profile {
        let mut section = "";
        let (mut private_key, mut address, mut dns, mut server_public, mut endpoint, mut allowed_ips, mut keepalive) = (None, None, None, None, None, None, None);
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            if line.starts_with('[') {
                section = line;
                assert!(matches!(section, "[Interface]" | "[Peer]"), "unknown section {section}");
                continue;
            }
            let (name, value) = line.split_once(" = ").unwrap_or_else(|| panic!("not `Key = value`: {line:?}"));
            match (section, name) {
                ("[Interface]", "PrivateKey") => private_key = Some(key(value)),
                ("[Interface]", "Address") => address = Some(value.strip_suffix("/32").expect("an address without /32").parse().unwrap()),
                ("[Interface]", "DNS") => dns = Some(value.parse().unwrap()),
                ("[Peer]", "PublicKey") => server_public = Some(key(value)),
                ("[Peer]", "Endpoint") => endpoint = Some(value.parse().unwrap()),
                ("[Peer]", "AllowedIPs") => allowed_ips = Some(value.to_string()),
                ("[Peer]", "PersistentKeepalive") => keepalive = Some(value.parse().unwrap()),
                other => panic!("unknown line in the profile: {other:?}"),
            }
        }
        Profile {
            private_key: private_key.expect("no PrivateKey"),
            address: address.expect("no Address"),
            dns: dns.expect("no DNS"),
            server_public: server_public.expect("no PublicKey"),
            endpoint: endpoint.expect("no Endpoint"),
            allowed_ips: allowed_ips.expect("no AllowedIPs"),
            keepalive: keepalive.expect("no PersistentKeepalive"),
        }
    }

    /// The public key that belongs to the profile's private key.
    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(self.private_key)).to_bytes()
    }
}

/// An IPv4 packet with a UDP datagram in it.
pub fn udp_packet(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp = UdpRepr { src_port, dst_port };
    let ip = Ipv4Repr { src_addr: src, dst_addr: dst, next_header: IpProtocol::Udp, payload_len: udp.header_len() + payload.len(), hop_limit: 64 };
    let mut packet = vec![0u8; ip.buffer_len() + ip.payload_len];
    let checksums = ChecksumCapabilities::default();
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet[..]), &checksums);
    let header = ip.buffer_len();
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut packet[header..]),
        &IpAddress::Ipv4(src),
        &IpAddress::Ipv4(dst),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &checksums,
    );
    packet
}

/// The UDP datagram of an IPv4 packet: source port, destination port, payload.
pub fn udp_of(packet: &[u8]) -> (Ipv4Addr, u16, Ipv4Addr, u16, Vec<u8>) {
    let ip = Ipv4Packet::new_checked(packet).expect("not an IPv4 packet");
    assert_eq!(ip.next_header(), IpProtocol::Udp);
    let udp = UdpPacket::new_checked(ip.payload()).expect("not a UDP datagram");
    (ip.src_addr(), udp.src_port(), ip.dst_addr(), udp.dst_port(), udp.payload().to_vec())
}

/// The WireGuard half of the test peer.
pub struct Link {
    tunn: Tunn,
    socket: UdpSocket,
    pub server: SocketAddr,
    pub address: Ipv4Addr,
    /// The last handshake initiation this peer sent, as it went out.
    pub last_init: Vec<u8>,
    /// How many handshakes of this peer's the server answered.
    pub handshakes: u32,
    inbox: VecDeque<Vec<u8>>,
}

impl Link {
    pub async fn new(profile: &Profile) -> Link {
        static INDEX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x1000);
        let index = INDEX.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tunn = Tunn::new(StaticSecret::from(profile.private_key), PublicKey::from(profile.server_public), None, Some(profile.keepalive), index, None);
        Link {
            tunn,
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            server: profile.endpoint,
            address: profile.address,
            last_init: Vec::new(),
            handshakes: 0,
            inbox: VecDeque::new(),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    async fn out(&mut self, datagram: Vec<u8>) {
        if datagram.len() == 148 && datagram[0] == 1 {
            self.last_init = datagram.clone();
        }
        let _ = self.socket.send_to(&datagram, self.server).await;
    }

    /// Sends one IP packet through the tunnel. Without a session yet, the packet waits in
    /// the tunnel and a handshake begins; it goes out when [`Link::pump`] sees the answer.
    pub async fn send_ip(&mut self, packet: &[u8]) {
        let mut buf = vec![0u8; packet.len().max(148) + 64];
        if let TunnResult::WriteToNetwork(datagram) = self.tunn.encapsulate(packet, &mut buf) {
            let datagram = datagram.to_vec();
            self.out(datagram).await;
        }
    }

    /// Begins a new handshake although the session is good: what a peer does when its
    /// rekey limit is reached.
    pub async fn rekey(&mut self) {
        let mut buf = vec![0u8; 256];
        match self.tunn.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(datagram) => {
                let datagram = datagram.to_vec();
                self.out(datagram).await;
            }
            other => panic!("no handshake initiation: {other:?}"),
        }
    }

    /// One UDP datagram as it comes, without the tunnel looking at it; `None` after `wait`.
    pub async fn raw_recv(&self, wait: Duration) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 2048];
        match tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
            _ => None,
        }
    }

    /// One UDP datagram as given, without the tunnel making it.
    pub async fn raw_send(&self, datagram: &[u8]) {
        self.socket.send_to(datagram, self.server).await.unwrap();
    }

    /// One datagram from the server, through the tunnel: what it decrypts to goes to the
    /// inbox, what the tunnel answers goes out.
    pub async fn take(&mut self, datagram: &[u8]) {
        let mut out = vec![0u8; 65535];
        let is_response = datagram.len() == 92 && datagram[0] == 2;
        let mut datagram = datagram;
        loop {
            match self.tunn.decapsulate(None, datagram, &mut out) {
                TunnResult::WriteToNetwork(reply) => {
                    if is_response && datagram.len() == 92 {
                        self.handshakes += 1;
                    }
                    let reply = reply.to_vec();
                    self.out(reply).await;
                    datagram = &[];
                }
                TunnResult::WriteToTunnelV4(packet, _) => {
                    self.inbox.push_back(packet.to_vec());
                    break;
                }
                _ => break,
            }
        }
    }

    /// The tunnel's timers: keepalive, handshake retry.
    pub async fn tick(&mut self) {
        let mut out = vec![0u8; 256];
        if let TunnResult::WriteToNetwork(datagram) = self.tunn.update_timers(&mut out) {
            let datagram = datagram.to_vec();
            self.out(datagram).await;
        }
    }

    /// Takes in one datagram from the server, if one comes within `wait`, and runs the
    /// tunnel's timers.
    pub async fn pump(&mut self, wait: Duration) {
        let mut buf = vec![0u8; 65535];
        if let Ok(Ok((n, _))) = tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await {
            self.take(&buf[..n]).await;
        }
        self.tick().await;
    }

    /// The next IP packet the server sent through the tunnel; `None` after `wait`.
    pub async fn recv_ip(&mut self, wait: Duration) -> Option<Vec<u8>> {
        let until = tokio::time::Instant::now() + wait;
        loop {
            if let Some(packet) = self.inbox.pop_front() {
                return Some(packet);
            }
            let left = until.checked_duration_since(tokio::time::Instant::now())?;
            if left.is_zero() {
                return None;
            }
            self.pump(left.min(Duration::from_millis(50))).await;
        }
    }

    /// Runs the tunnel until the server has answered `n` handshakes of this peer in all.
    pub async fn until_handshakes(&mut self, n: u32) {
        let until = tokio::time::Instant::now() + Duration::from_secs(8);
        while self.handshakes < n {
            assert!(tokio::time::Instant::now() < until, "the server answered {} handshakes, expected {n}", self.handshakes);
            self.pump(Duration::from_millis(50)).await;
        }
    }

    /// Moves to another UDP port, as a phone that goes from Wi-Fi to mobile data moves to
    /// another address. The session is kept.
    pub async fn rebind(&mut self) {
        self.socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    }
}

// ---------------------------------------------------------------------------------------
// The phone: a link and a TCP/IP stack.

use std::io;
use std::net::SocketAddrV4;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::wire::{HardwareAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

/// The MTU a WireGuard interface has when its profile names none.
pub const DEFAULT_MTU: usize = 1420;

struct PhoneQueue {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct PhoneRx(Vec<u8>);
struct PhoneTx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for PhoneRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for PhoneTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for PhoneQueue {
    type RxToken<'a> = PhoneRx;
    type TxToken<'a> = PhoneTx<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(PhoneRx, PhoneTx<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((PhoneRx(packet), PhoneTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<PhoneTx<'_>> {
        Some(PhoneTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct PhoneInner {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: PhoneQueue,
    start: std::time::Instant,
    next_port: u16,
}

impl PhoneInner {
    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.start.elapsed().as_micros() as i64)
    }
}

struct PhoneNet {
    inner: Mutex<PhoneInner>,
    wake: Notify,
    /// UDP packets for a port a [`PhoneUdp`] has: they go to it, not to `others`.
    udp: Mutex<std::collections::HashMap<u16, mpsc::UnboundedSender<Vec<u8>>>>,
    /// IP packets from the server that are not TCP: UDP answers, echo replies.
    others: Mutex<VecDeque<Vec<u8>>>,
    other_arrived: Notify,
    handshakes: AtomicU32,
    /// Every FIN that came, as the phone's port and the address it came from: an orderly
    /// end, which a reset that follows does not undo for an app that read it first.
    fins: Mutex<Vec<(u16, SocketAddrV4)>>,
}

impl PhoneNet {
    fn lock(&self) -> MutexGuard<'_, PhoneInner> {
        self.inner.lock().unwrap()
    }
}

enum Cmd {
    Ip(Vec<u8>),
    Rebind,
    Rekey,
}

/// A device that joined: it opens TCP connections and sends UDP through the tunnel.
pub struct Phone {
    net: Arc<PhoneNet>,
    cmds: mpsc::UnboundedSender<Cmd>,
    task: tokio::task::JoinHandle<()>,
    pub address: Ipv4Addr,
}

impl Drop for Phone {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Phone {
    /// Joins with `profile`, its interface having `mtu`.
    pub async fn join(profile: &Profile, mtu: usize) -> Phone {
        let link = Link::new(profile).await;
        let mut device = PhoneQueue { rx: VecDeque::new(), tx: VecDeque::new(), mtu };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = u64::from(link.local_addr().port()) << 20 | 0x5eed;
        let mut iface = Interface::new(config, &mut device, smoltcp::time::Instant::from_micros(0));
        iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(IpAddress::Ipv4(profile.address), 24)).unwrap());
        iface.routes_mut().add_default_ipv4_route(profile.dns).unwrap();
        let net = Arc::new(PhoneNet {
            inner: Mutex::new(PhoneInner { iface, sockets: SocketSet::new(Vec::new()), device, start: std::time::Instant::now(), next_port: 49152 }),
            wake: Notify::new(),
            udp: Mutex::default(),
            others: Mutex::new(VecDeque::new()),
            fins: Mutex::new(Vec::new()),
            other_arrived: Notify::new(),
            handshakes: AtomicU32::new(0),
        });
        let (cmds, arriving) = mpsc::unbounded_channel();
        let task = tokio::spawn(drive(link, net.clone(), arriving));
        Phone { net, cmds, task, address: profile.address }
    }

    /// How many handshakes of this phone's the server has answered.
    pub fn handshakes(&self) -> u32 {
        self.net.handshakes.load(Ordering::SeqCst)
    }

    /// Opens a TCP connection to `dst` through the tunnel. An error when it is refused, or
    /// not up after `wait`.
    pub async fn connect_within(&self, dst: SocketAddr, wait: Duration) -> io::Result<PhoneStream> {
        let SocketAddr::V4(dst) = dst else { panic!("the tunnel is IPv4") };
        let (handle, port) = {
            let mut inner = self.net.lock();
            let inner = &mut *inner;
            let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; 65535]), tcp::SocketBuffer::new(vec![0u8; 65535]));
            socket.set_nagle_enabled(false);
            inner.next_port += 1;
            socket.connect(inner.iface.context(), (IpAddress::Ipv4(*dst.ip()), dst.port()), inner.next_port).unwrap();
            (inner.sockets.add(socket), inner.next_port)
        };
        self.net.wake.notify_one();
        let until = tokio::time::Instant::now() + wait;
        loop {
            let state = self.net.lock().sockets.get::<tcp::Socket>(handle).state();
            match state {
                tcp::State::SynSent => {}
                tcp::State::Closed => return Err(io::ErrorKind::ConnectionRefused.into()),
                _ => return Ok(PhoneStream { net: self.net.clone(), handle, port, dst }),
            }
            if tokio::time::Instant::now() >= until {
                self.net.lock().sockets.remove(handle);
                return Err(io::ErrorKind::TimedOut.into());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub async fn connect(&self, dst: SocketAddr) -> PhoneStream {
        self.connect_within(dst, Duration::from_secs(10)).await.unwrap_or_else(|e| panic!("no connection to {dst} through the tunnel: {e}"))
    }

    /// Sends one IP packet as it is.
    pub fn send_ip(&self, packet: Vec<u8>) {
        self.cmds.send(Cmd::Ip(packet)).unwrap();
    }

    /// Sends one UDP datagram from this phone's `src_port` to `dst`.
    pub fn udp_send(&self, src_port: u16, dst: SocketAddrV4, payload: &[u8]) {
        self.send_ip(udp_packet(self.address, src_port, *dst.ip(), dst.port(), payload));
    }

    /// The next IP packet from the server that is not TCP; `None` after `wait`.
    pub async fn recv_other(&self, wait: Duration) -> Option<Vec<u8>> {
        let until = tokio::time::Instant::now() + wait;
        loop {
            if let Some(packet) = self.net.others.lock().unwrap().pop_front() {
                return Some(packet);
            }
            if tokio::time::timeout_at(until, self.net.other_arrived.notified()).await.is_err() {
                return self.net.others.lock().unwrap().pop_front();
            }
        }
    }

    /// Moves to another UDP port: see [`Link::rebind`].
    pub fn rebind(&self) {
        self.cmds.send(Cmd::Rebind).unwrap();
    }

    /// Begins a new handshake: see [`Link::rekey`].
    pub fn rekey(&self) {
        self.cmds.send(Cmd::Rekey).unwrap();
    }

    /// A UDP socket of the phone's, on a port of its own: what a QUIC client on the device
    /// sends and receives through the tunnel (`quinn` takes it as its socket).
    pub fn udp_socket(&self) -> PhoneUdp {
        static NEXT: AtomicU32 = AtomicU32::new(50_000);
        let port = NEXT.fetch_add(1, Ordering::Relaxed) as u16;
        let (tx, rx) = mpsc::unbounded_channel();
        self.net.udp.lock().unwrap().insert(port, tx);
        PhoneUdp { port, address: self.address, cmds: self.cmds.clone(), arriving: Mutex::new(rx), sent: AtomicU64::new(0) }
    }
}

/// A UDP socket on the phone ([`Phone::udp_socket`]), as `quinn` uses one.
#[derive(Debug)]
pub struct PhoneUdp {
    pub port: u16,
    address: Ipv4Addr,
    cmds: mpsc::UnboundedSender<Cmd>,
    arriving: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    /// Datagrams sent.
    pub sent: AtomicU64,
}

/// A socket the tunnel never makes wait.
#[derive(Debug)]
struct Writable;

impl quinn::UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for PhoneUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let SocketAddr::V4(to) = transmit.destination else { return Err(io::ErrorKind::AddrNotAvailable.into()) };
        let size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        for datagram in transmit.contents.chunks(size) {
            self.sent.fetch_add(1, Ordering::Relaxed);
            let _ = self.cmds.send(Cmd::Ip(udp_packet(self.address, self.port, *to.ip(), to.port(), datagram)));
        }
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [io::IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta]) -> Poll<io::Result<usize>> {
        let mut arriving = self.arriving.lock().unwrap();
        match arriving.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                let (src, src_port, dst, _, payload) = udp_of(&packet);
                let len = payload.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&payload[..len]);
                let mut m = quinn::udp::RecvMeta::default();
                m.addr = SocketAddr::from((src, src_port));
                m.len = len;
                m.stride = len;
                m.dst_ip = Some(dst.into());
                meta[0] = m;
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from((self.address, self.port)))
    }
}

/// Whether `packet` is a bare ACK that repeats the last one to a socket of the phone's
/// whose own FIN is all it has outstanding: kept from it. A device's TCP sends a FIN it
/// lost again; `smoltcp` (0.14) does not once three such repeats have made it begin a fast
/// retransmit, which with nothing but the FIN outstanding sends nothing and stops the
/// retransmission timer. The proxy's stack keeps the same repeats from itself
/// (`geist_core::wg::tcp`); the phone, which stands in for a device, does here.
fn repeats_an_ack_before_a_fin(inner: &PhoneInner, packet: &[u8], last_acks: &mut std::collections::HashMap<SocketHandle, u32>) -> bool {
    let Ok(ip) = Ipv4Packet::new_checked(packet) else { return false };
    let Ok(tcp) = smoltcp::wire::TcpPacket::new_checked(ip.payload()) else { return false };
    if !tcp.ack() || tcp.syn() || tcp.fin() || tcp.rst() || !tcp.payload().is_empty() {
        return false;
    }
    let from = IpEndpoint::new(IpAddress::Ipv4(ip.src_addr()), tcp.src_port());
    let found = inner.sockets.iter().find_map(|(handle, socket)| match socket {
        smoltcp::socket::Socket::Tcp(socket) if socket.local_endpoint().is_some_and(|local| local.port == tcp.dst_port()) && socket.remote_endpoint() == Some(from) => Some((handle, socket)),
        _ => None,
    });
    let Some((handle, socket)) = found else { return false };
    if !matches!(socket.state(), tcp::State::FinWait1 | tcp::State::Closing | tcp::State::LastAck) || socket.send_queue() > 0 {
        last_acks.remove(&handle);
        return false;
    }
    let ack = tcp.ack_number().0 as u32;
    last_acks.insert(handle, ack) == Some(ack)
}

async fn drive(mut link: Link, net: Arc<PhoneNet>, mut cmds: mpsc::UnboundedReceiver<Cmd>) {
    let mut buf = vec![0u8; 65535];
    let mut last_acks = std::collections::HashMap::new();
    loop {
        let (out, delay) = {
            let mut inner = net.lock();
            let inner = &mut *inner;
            let now = inner.now();
            inner.iface.poll(now, &mut inner.device, &mut inner.sockets);
            let out: Vec<Vec<u8>> = inner.device.tx.drain(..).collect();
            (out, inner.iface.poll_delay(now, &inner.sockets))
        };
        for packet in out {
            link.send_ip(&packet).await;
        }
        let wait = delay.map_or(Duration::from_millis(50), |delay| Duration::from_micros(delay.total_micros()).clamp(Duration::from_millis(1), Duration::from_millis(50)));
        let received = tokio::select! {
            cmd = cmds.recv() => match cmd {
                None => return,
                Some(Cmd::Ip(packet)) => { link.send_ip(&packet).await; None }
                Some(Cmd::Rebind) => { link.rebind().await; None }
                Some(Cmd::Rekey) => { link.rekey().await; None }
            },
            received = link.socket.recv_from(&mut buf) => received.ok().map(|(len, _)| len),
            _ = net.wake.notified() => None,
            _ = tokio::time::sleep(wait) => None,
        };
        if let Some(len) = received {
            link.take(&buf[..len]).await;
        }
        link.tick().await;
        net.handshakes.store(link.handshakes, Ordering::SeqCst);
        while let Some(packet) = link.inbox.pop_front() {
            if packet.len() > 9 && packet[9] == 6 {
                if let Some(fin) = fin_of(&packet) {
                    net.fins.lock().unwrap().push(fin);
                }
                let mut inner = net.lock();
                if repeats_an_ack_before_a_fin(&inner, &packet, &mut last_acks) {
                    continue;
                }
                inner.device.rx.push_back(packet);
            } else if let Some(socket) = udp_port_of(&packet).and_then(|port| net.udp.lock().unwrap().get(&port).cloned()) {
                let _ = socket.send(packet);
            } else {
                net.others.lock().unwrap().push_back(packet);
                net.other_arrived.notify_one();
            }
        }
    }
}

/// The destination port of a UDP datagram that is whole in its packet; `None` for any
/// other packet.
fn udp_port_of(packet: &[u8]) -> Option<u16> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Udp || ip.more_frags() || ip.frag_offset() != 0 {
        return None;
    }
    Some(UdpPacket::new_checked(ip.payload()).ok()?.dst_port())
}

/// The phone's port and the sender of a TCP segment that carries a FIN; `None` for any
/// other packet.
fn fin_of(packet: &[u8]) -> Option<(u16, SocketAddrV4)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload()).ok()?;
    tcp.fin().then(|| (tcp.dst_port(), SocketAddrV4::new(ip.src_addr(), tcp.src_port())))
}

/// A TCP connection of the phone's, through the tunnel.
pub struct PhoneStream {
    net: Arc<PhoneNet>,
    handle: SocketHandle,
    /// The phone's port, and where the connection was made to.
    port: u16,
    dst: SocketAddrV4,
}

impl PhoneStream {
    /// Ends the connection with a reset, as an app that is killed does.
    pub fn reset(self) {
        self.net.lock().sockets.get_mut::<tcp::Socket>(self.handle).abort();
        self.net.wake.notify_one();
        std::mem::forget(self);
    }

    /// Whether a FIN came on this connection: the other side said it had ended it in order.
    pub fn fin_arrived(&self) -> bool {
        self.net.fins.lock().unwrap().contains(&(self.port, self.dst))
    }

    /// The largest segment the other side said it takes: what the proxy's SYN-ACK named.
    pub fn state(&self) -> tcp::State {
        self.net.lock().sockets.get::<tcp::Socket>(self.handle).state()
    }
}

impl AsyncRead for PhoneStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut inner = self.net.lock();
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.can_recv() {
            let taken = socket.recv_slice(buf.initialize_unfilled()).unwrap();
            buf.advance(taken);
            self.net.wake.notify_one();
            return Poll::Ready(Ok(()));
        }
        if !socket.may_recv() {
            // A reset and a FIN are told apart by where the socket is.
            return Poll::Ready(if socket.state() == tcp::State::Closed { Err(io::ErrorKind::ConnectionReset.into()) } else { Ok(()) });
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for PhoneStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut inner = self.net.lock();
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        if !socket.may_send() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if socket.can_send() {
            let put = socket.send_slice(buf).unwrap();
            if put > 0 {
                self.net.wake.notify_one();
                return Poll::Ready(Ok(put));
            }
        }
        socket.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.net.lock().sockets.get_mut::<tcp::Socket>(self.handle).close();
        self.net.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for PhoneStream {
    fn drop(&mut self) {
        self.net.lock().sockets.get_mut::<tcp::Socket>(self.handle).close();
        self.net.wake.notify_one();
    }
}

// ---------------------------------------------------------------------------------------
// The bad network.

/// What the network between the phone and the server does to datagrams, each way. The
/// rates are per thousand.
#[derive(Clone, Copy, Default)]
pub struct Weather {
    /// The same seed is the same sequence of decisions.
    pub seed: u64,
    pub loss: u64,
    pub duplication: u64,
    /// A datagram that is held back is overtaken by one to three later ones.
    pub reordering: u64,
    /// The path's MTU, as the largest UDP payload it carries: longer datagrams vanish.
    pub largest: Option<usize>,
}

#[derive(Default)]
pub struct ShimStats {
    pub passed: AtomicU64,
    pub lost: AtomicU64,
    pub duplicated: AtomicU64,
    pub reordered: AtomicU64,
    pub too_long: AtomicU64,
}

/// A UDP relay on loopback between a phone and the server that treats datagrams as
/// [`Weather`] says. The phone is given the relay's address as the server's.
pub struct Shim {
    pub addr: SocketAddr,
    pub stats: Arc<ShimStats>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Shim {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Way {
    state: u64,
    held: Vec<(u64, Vec<u8>)>,
}

impl Way {
    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state >> 11
    }
}

impl Shim {
    pub async fn start(server: SocketAddr, weather: Weather) -> Shim {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let stats = Arc::new(ShimStats::default());
        let counted = stats.clone();
        let task = tokio::spawn(async move {
            let stats = counted;
            let mut phone: Option<SocketAddr> = None;
            let mut ways = [Way { state: weather.seed | 1, held: Vec::new() }, Way { state: weather.seed.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15 | 1, held: Vec::new() }];
            let mut buf = vec![0u8; 65535];
            loop {
                let holding = ways.iter().any(|way| !way.held.is_empty());
                let received = tokio::select! {
                    received = socket.recv_from(&mut buf) => received.ok(),
                    // What is held back is not held for ever when nothing follows it.
                    _ = tokio::time::sleep(Duration::from_millis(15)), if holding => None,
                };
                let Some((len, from)) = received else {
                    for (way, to) in ways.iter_mut().zip([phone, Some(server)]) {
                        for (_, datagram) in way.held.drain(..) {
                            if let Some(to) = to {
                                let _ = socket.send_to(&datagram, to).await;
                            }
                        }
                    }
                    continue;
                };
                let up = from != server;
                if up {
                    phone = Some(from);
                }
                let Some(to) = (if up { Some(server) } else { phone }) else { continue };
                let way = &mut ways[usize::from(up)];
                // The ones that were held back before this one are one datagram nearer.
                let mut release = Vec::new();
                way.held.retain_mut(|(left, datagram)| {
                    *left -= 1;
                    if *left == 0 {
                        release.push(std::mem::take(datagram));
                    }
                    *left > 0
                });
                let dice = way.next() % 1000;
                if weather.largest.is_some_and(|largest| len > largest) {
                    stats.too_long.fetch_add(1, Ordering::Relaxed);
                } else if dice < weather.loss {
                    stats.lost.fetch_add(1, Ordering::Relaxed);
                } else if dice < weather.loss + weather.reordering {
                    stats.reordered.fetch_add(1, Ordering::Relaxed);
                    let after = 1 + way.next() % 3;
                    way.held.push((after, buf[..len].to_vec()));
                } else {
                    stats.passed.fetch_add(1, Ordering::Relaxed);
                    let _ = socket.send_to(&buf[..len], to).await;
                    if way.next() % 1000 < weather.duplication {
                        stats.duplicated.fetch_add(1, Ordering::Relaxed);
                        let _ = socket.send_to(&buf[..len], to).await;
                    }
                }
                for datagram in release {
                    let _ = socket.send_to(&datagram, to).await;
                }
            }
        });
        Shim { addr, stats, task }
    }
}

/// An IPv4 packet with a TCP SYN in it, as the first packet of a connection that is then
/// never gone on with.
pub fn syn_packet(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
    use smoltcp::wire::{TcpControl, TcpPacket, TcpRepr, TcpSeqNumber};
    let tcp = TcpRepr {
        src_port,
        dst_port,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(i32::from(src_port) * 1000),
        ack_number: None,
        window_len: 4096,
        window_scale: None,
        max_seg_size: Some(1380),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = Ipv4Repr { src_addr: src, dst_addr: dst, next_header: IpProtocol::Tcp, payload_len: tcp.buffer_len(), hop_limit: 64 };
    let mut packet = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
    let checksums = ChecksumCapabilities::default();
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet[..]), &checksums);
    let header = ip.buffer_len();
    tcp.emit(&mut TcpPacket::new_unchecked(&mut packet[header..]), &IpAddress::Ipv4(src), &IpAddress::Ipv4(dst), &checksums);
    packet
}
