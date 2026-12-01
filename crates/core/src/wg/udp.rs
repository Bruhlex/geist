//! UDP from the tunnel, forwarded untouched: each flow — a peer's address and port, and
//! where it sends — has an ordinary UDP socket of this machine, and what comes back on
//! that socket goes back into the tunnel as the answer. Nothing is read or changed.
//!
//! A flow that is silent for [`IDLE`] is closed, and then says in the index what it
//! carried:
//!
//! ```json
//! {"kind":"udp","t":"…","peer":"iPhone","dst":"1.2.3.4:443","packets_out":N,"packets_in":N,"bytes_out":N,"bytes_in":N}
//! ```
//!
//! (`t` is when the flow began; the bytes are those of the datagrams' payloads. A flow
//! that is open when the proxy stops says so then.) A flow to a port read as QUIC that the
//! QUIC side passed on untouched ([`crate::quic`]) also says why, and the record of its
//! connection when the ClientHello could be read: `"reason":"passthrough","conn":7`. A peer has at most
//! [`MAX_FLOWS_PER_PEER`] flows, all peers together [`MAX_FLOWS`], fewer when the limit on
//! open files is low ([`crate::fdlimit::budget`]); a datagram that would open one more is
//! dropped.
//!
//! A flow is one socket (one descriptor) and one task: the task reads the socket and sends
//! the device's datagrams on it, awaiting the socket's readiness as the runtime knows it —
//! a socket that was just made is not known to be writable until the runtime has looked,
//! and a `try_send` before that would lose the flow's first datagram.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket, UdpRepr};
use time::OffsetDateTime;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::endpoint::PeerId;
use crate::session::Session;

/// How long a flow may be silent, both ways, before it is closed.
pub const IDLE: Duration = Duration::from_secs(30);
/// How many flows one peer may have open, at most.
pub const MAX_FLOWS_PER_PEER: usize = 128;
/// How many flows there may be in all, at most: each is a socket of this machine.
pub const MAX_FLOWS: usize = 256;
/// How many of a device's datagrams may wait for its flow's socket. One that finds no room
/// is lost, as UDP is.
const OUTGOING: usize = 64;
/// How many answers may wait to go into the tunnel. A flow whose answers find no room
/// waits; what the site sends meanwhile stays in its socket, and beyond that is lost, as
/// UDP is.
const ANSWERS: usize = 256;
const IPV4_HEADER: usize = 20;
const UDP_HEADER: usize = 8;

/// A flow, by its two ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub peer: PeerId,
    /// The device's address in the tunnel, and its port.
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
}

/// A datagram that came back for a flow.
pub(crate) struct Answer {
    pub key: Key,
    pub payload: Vec<u8>,
}

/// What the task of a flow's socket tells the flow.
#[derive(Default)]
struct Seen {
    packets: AtomicU64,
    bytes: AtomicU64,
    /// When the last answer came, in milliseconds since [`Flows::start`].
    at_ms: AtomicU64,
    /// What left for the site: counted when the socket took it.
    packets_out: AtomicU64,
    bytes_out: AtomicU64,
}

struct Flow {
    /// The device's datagrams, to the flow's task, which sends them on its socket.
    outgoing: mpsc::Sender<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
    seen: Arc<Seen>,
    last_out: Instant,
    /// For the index: `None` for a flow that began while recording was off.
    session: Option<Arc<Session>>,
    began: OffsetDateTime,
    name: Arc<str>,
    dst: SocketAddrV4,
    /// Why the QUIC side passed the flow on, when it did.
    reason: Option<String>,
    /// The record of the QUIC connection the flow is, kept open as long as the flow is.
    record: Option<(Option<u64>, crate::connstore::Closing)>,
}

impl Drop for Flow {
    /// The flow is over, however it ends: its socket is closed and its line written.
    fn drop(&mut self) {
        self.task.abort();
        let Some(session) = &self.session else { return };
        let mut line = json!({
            "kind": "udp",
            "t": crate::render::index_time(self.began),
            "peer": &*self.name,
            "dst": self.dst.to_string(),
            "packets_out": self.seen.packets_out.load(Ordering::Relaxed),
            "packets_in": self.seen.packets.load(Ordering::Relaxed),
            "bytes_out": self.seen.bytes_out.load(Ordering::Relaxed),
            "bytes_in": self.seen.bytes.load(Ordering::Relaxed),
        });
        if let Some(reason) = &self.reason {
            line["reason"] = reason.as_str().into();
            line["conn"] = self.record.as_ref().and_then(|(conn, _)| *conn).into();
        }
        // A failure is the session's to complain about.
        let _ = session.append(&line, false);
    }
}

/// Why a datagram opened no flow.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The peer, or the proxy, has as many flows as it may.
    TooMany,
    /// The system gave no socket.
    NoSocket,
}

/// Every open flow.
pub(crate) struct Flows {
    flows: HashMap<Key, Flow>,
    per_peer: HashMap<PeerId, usize>,
    /// How many flows there may be, in all and of one peer.
    max: usize,
    max_per_peer: usize,
    answers: mpsc::Sender<Answer>,
    session: Arc<Session>,
    start: Instant,
}

impl Flows {
    /// The flows, at most `max` of them and `max_per_peer` of one peer, and where their
    /// answers arrive.
    pub fn new(session: Arc<Session>, max: usize, max_per_peer: usize) -> (Flows, mpsc::Receiver<Answer>) {
        let (answers, arriving) = mpsc::channel(ANSWERS);
        (Flows { flows: HashMap::new(), per_peer: HashMap::new(), max, max_per_peer, answers, session, start: Instant::now() }, arriving)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Sends one datagram of a peer on its way: to its flow's task, which sends it on the
    /// flow's socket; the first of a flow opens it. `Ok(true)` when it opened one. Nothing
    /// here waits: a datagram that finds the flow's queue full is lost.
    pub fn send(&mut self, key: Key, name: &Arc<str>, payload: &[u8]) -> Result<bool, Refused> {
        let opened = !self.flows.contains_key(&key);
        if opened {
            if self.flows.len() >= self.max || self.per_peer.get(&key.peer).copied().unwrap_or(0) >= self.max_per_peer {
                return Err(Refused::TooMany);
            }
            let socket = open(key.dst).map_err(|_| Refused::NoSocket)?;
            let seen = Arc::new(Seen::default());
            let (outgoing, to_send) = mpsc::channel(OUTGOING);
            let task = tokio::spawn(run(socket, to_send, key, seen.clone(), self.answers.clone(), self.start));
            let session = self.session.recording().then(|| self.session.clone());
            self.flows.insert(key, Flow { outgoing, task, seen, last_out: Instant::now(), began: self.session.now(), session, name: name.clone(), dst: key.dst, reason: None, record: None });
            *self.per_peer.entry(key.peer).or_default() += 1;
        }
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.last_out = Instant::now();
            // Counted when the socket takes it (by the task), not here.
            let _ = flow.outgoing.try_send(payload.to_vec());
        }
        Ok(opened)
    }

    /// Says why the QUIC side passed flow `key` on, and hands it the record of its
    /// connection, which ends with it. Only the first word counts.
    pub fn note(&mut self, key: &Key, passed: crate::quic::Passed) {
        if let Some(flow) = self.flows.get_mut(key)
            && flow.reason.is_none()
        {
            flow.reason = Some(passed.reason);
            flow.record = passed.record.map(|record| (record.number(), record.closing()));
        }
    }

    fn close(&mut self, key: &Key) {
        if self.flows.remove(key).is_some()
            && let Some(count) = self.per_peer.get_mut(&key.peer)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_peer.remove(&key.peer);
            }
        }
    }

    /// Closes the flows that have been silent both ways for [`IDLE`] at `now`.
    pub fn sweep(&mut self, now: Instant) {
        let start = self.start;
        let idle: Vec<Key> = self
            .flows
            .iter()
            .filter(|(_, flow)| {
                let last_in = start + Duration::from_millis(flow.seen.at_ms.load(Ordering::Relaxed));
                now.saturating_duration_since(flow.last_out.max(last_in)) >= IDLE
            })
            .map(|(key, _)| *key)
            .collect();
        for key in idle {
            self.close(&key);
        }
    }

    /// Closes the flows of every peer `gone` says is one no more.
    pub fn close_peers(&mut self, gone: impl Fn(&PeerId) -> bool) {
        let over: Vec<Key> = self.flows.keys().filter(|key| gone(&key.peer)).copied().collect();
        for key in over {
            self.close(&key);
        }
    }
}

/// A UDP socket of this machine for one flow, connected to where the flow goes: only that
/// address is heard on it. Made without waiting. One descriptor.
fn open(dst: SocketAddrV4) -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(dst)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

/// A flow's task, until the flow is closed: sends the device's datagrams on the flow's
/// socket, in the order they came, and reads what comes back on it. A send waits for the
/// socket to be writable, as the runtime learns it (a new socket: on its next look).
async fn run(socket: UdpSocket, mut to_send: mpsc::Receiver<Vec<u8>>, key: Key, seen: Arc<Seen>, answers: mpsc::Sender<Answer>, start: Instant) {
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            datagram = to_send.recv() => {
                let Some(datagram) = datagram else { return };
                // One the socket refuses (the site's machine said nobody listens there, an
                // ICMP error reported on a connected socket) did not leave.
                if socket.send(&datagram).await.is_ok() {
                    seen.packets_out.fetch_add(1, Ordering::Relaxed);
                    seen.bytes_out.fetch_add(datagram.len() as u64, Ordering::Relaxed);
                }
            }
            received = socket.recv(&mut buf) => match received {
                Ok(len) => {
                    seen.packets.fetch_add(1, Ordering::Relaxed);
                    seen.bytes.fetch_add(len as u64, Ordering::Relaxed);
                    seen.at_ms.store(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX), Ordering::Relaxed);
                    if answers.send(Answer { key, payload: buf[..len].to_vec() }).await.is_err() {
                        return;
                    }
                }
                // The site's machine said nobody listens there: the flow stays, the device
                // may try again.
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            },
        }
    }
}

/// A UDP datagram of a peer, out of its IPv4 packet: where it goes and what it carries.
/// `None` for what is not a whole UDP datagram with a good checksum.
pub(crate) fn parse(ip: &Ipv4Packet<&[u8]>) -> Option<(u16, u16, Vec<u8>)> {
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    let repr = UdpRepr::parse(&udp, &IpAddress::Ipv4(ip.src_addr()), &IpAddress::Ipv4(ip.dst_addr()), &ChecksumCapabilities::default()).ok()?;
    Some((repr.src_port, repr.dst_port, udp.payload().to_vec()))
}

/// An answer as the IPv4 packets that carry it into the tunnel: one, or — when the
/// datagram is longer than a packet of `mtu` bytes holds — its fragments. `ident` is the
/// IP identification the fragments share.
pub(crate) fn packets(from: SocketAddrV4, to: SocketAddrV4, payload: &[u8], mtu: usize, ident: u16) -> Vec<Vec<u8>> {
    let repr = UdpRepr { src_port: from.port(), dst_port: to.port() };
    let mut datagram = vec![0u8; UDP_HEADER + payload.len()];
    repr.emit(
        &mut UdpPacket::new_unchecked(&mut datagram[..]),
        &IpAddress::Ipv4(*from.ip()),
        &IpAddress::Ipv4(*to.ip()),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    // A fragment's payload is a multiple of eight bytes, but for the last one's.
    let room = (mtu.saturating_sub(IPV4_HEADER) & !7).max(8);
    let pieces: Vec<&[u8]> = if datagram.len() + IPV4_HEADER <= mtu { vec![&datagram[..]] } else { datagram.chunks(room).collect() };
    let last = pieces.len() - 1;
    let mut offset = 0;
    pieces
        .iter()
        .enumerate()
        .map(|(at, piece)| {
            let mut bytes = vec![0u8; IPV4_HEADER + piece.len()];
            let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ip.set_version(4);
            ip.set_header_len(IPV4_HEADER as u8);
            ip.set_total_len((IPV4_HEADER + piece.len()) as u16);
            ip.set_ident(ident);
            ip.set_dont_frag(false);
            ip.set_more_frags(at != last);
            ip.set_frag_offset(offset as u16);
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Udp);
            ip.set_src_addr(*from.ip());
            ip.set_dst_addr(*to.ip());
            ip.fill_checksum();
            ip.payload_mut().copy_from_slice(piece);
            offset += piece.len();
            bytes
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16, dst: SocketAddrV4) -> Key {
        Key { peer: PeerId::from_public_key([1; 32]), src: SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 2), port), dst }
    }

    fn udp_lines(dir: &std::path::Path) -> Vec<serde_json::Value> {
        let index = std::fs::read_to_string(dir.join("index.jsonl")).unwrap();
        index.lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()).filter(|line| line["kind"] == "udp").collect()
    }

    #[tokio::test]
    async fn a_flow_that_is_silent_for_thirty_seconds_is_closed_and_says_what_it_carried() {
        let tmp = tempfile::tempdir().unwrap();
        let session = Session::create(&tmp.path().join("s")).unwrap();
        let site = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(dst) = site.local_addr().unwrap() else { unreachable!() };
        let (mut flows, mut answers) = Flows::new(session.clone(), MAX_FLOWS, MAX_FLOWS_PER_PEER);
        let name: Arc<str> = Arc::from("iPhone");

        // The first datagram of a flow, sent the instant its socket is made, is not lost.
        assert_eq!(flows.send(key(4000, dst), &name, b"one"), Ok(true));
        assert_eq!(flows.send(key(4000, dst), &name, b"three"), Ok(false));
        // The site answers the flow's socket, and the answer names the flow.
        let mut buf = [0u8; 64];
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), site.recv_from(&mut buf)).await.expect("the flow's first datagram was lost").unwrap();
        assert_eq!(&buf[..len], b"one");
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), site.recv_from(&mut buf)).await.expect("the second datagram was lost").unwrap();
        assert_eq!(&buf[..len], b"three", "in the order they came");
        site.send_to(b"answer", from).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), answers.recv()).await.unwrap().unwrap();
        assert_eq!((answer.key, &answer.payload[..]), (key(4000, dst), &b"answer"[..]));

        // Not yet thirty seconds: it stays. Then it goes, and its line is in the index.
        let now = Instant::now();
        flows.sweep(now + IDLE - Duration::from_secs(1));
        assert_eq!(flows.len(), 1);
        assert!(udp_lines(session.dir()).is_empty());
        flows.sweep(now + IDLE + Duration::from_secs(1));
        assert_eq!(flows.len(), 0);
        let lines = udp_lines(session.dir());
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line = &lines[0];
        assert_eq!(line.as_object().unwrap().keys().collect::<Vec<_>>(), ["kind", "t", "peer", "dst", "packets_out", "packets_in", "bytes_out", "bytes_in"]);
        assert_eq!((line["peer"].as_str(), line["dst"].as_str()), (Some("iPhone"), Some(dst.to_string().as_str())));
        assert_eq!((line["packets_out"].as_u64(), line["bytes_out"].as_u64(), line["packets_in"].as_u64(), line["bytes_in"].as_u64()), (Some(2), Some(8), Some(1), Some(6)));
        // The flow's socket is closed: the site's next datagram reaches nobody here.
        assert_eq!(flows.send(key(4000, dst), &name, b"again"), Ok(true));
    }

    #[tokio::test]
    async fn a_peer_has_a_bounded_number_of_flows_and_none_is_recorded_while_recording_is_off() {
        let tmp = tempfile::tempdir().unwrap();
        let session = Session::create(&tmp.path().join("s")).unwrap();
        session.set_recording(false);
        let site = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(dst) = site.local_addr().unwrap() else { unreachable!() };
        let (mut flows, _answers) = Flows::new(session.clone(), MAX_FLOWS, MAX_FLOWS_PER_PEER);
        let name: Arc<str> = Arc::from("iPhone");
        for port in 0..MAX_FLOWS_PER_PEER as u16 {
            assert_eq!(flows.send(key(1000 + port, dst), &name, b"x"), Ok(true));
        }
        assert_eq!(flows.send(key(9, dst), &name, b"x"), Err(Refused::TooMany));
        // One of its flows that exist goes on; another peer has its own count.
        assert_eq!(flows.send(key(1000, dst), &name, b"x"), Ok(false));
        let other = Key { peer: PeerId::from_public_key([2; 32]), ..key(9, dst) };
        assert_eq!(flows.send(other, &name, b"x"), Ok(true));
        flows.close_peers(|peer| *peer == other.peer);
        assert_eq!(flows.len(), MAX_FLOWS_PER_PEER);
        drop(flows);
        assert!(udp_lines(session.dir()).is_empty(), "flows that began while recording was off were recorded");
    }

    #[test]
    fn an_answer_longer_than_a_packet_goes_in_fragments_that_make_it_whole() {
        let (from, to) = (SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 53), SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 2), 4000));
        // One packet when it fits, and that packet parses back.
        let small = packets(from, to, b"hello", 1280, 7);
        assert_eq!(small.len(), 1);
        let ip = Ipv4Packet::new_checked(&small[0][..]).unwrap();
        assert!(ip.verify_checksum() && !ip.more_frags() && ip.frag_offset() == 0);
        assert_eq!(parse(&ip), Some((53, 4000, b"hello".to_vec())));

        let payload: Vec<u8> = (0..3000u32).map(|n| n as u8).collect();
        let pieces = packets(from, to, &payload, 1280, 8);
        assert_eq!(pieces.len(), 3);
        let mut whole = Vec::new();
        for (at, piece) in pieces.iter().enumerate() {
            assert!(piece.len() <= 1280);
            let ip = Ipv4Packet::new_checked(&piece[..]).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!((ip.ident(), ip.more_frags(), usize::from(ip.frag_offset())), (8, at != 2, whole.len()));
            assert_eq!((ip.src_addr(), ip.dst_addr(), ip.next_header()), (*from.ip(), *to.ip(), IpProtocol::Udp));
            if at != 2 {
                assert_eq!(ip.payload().len() % 8, 0);
            }
            whole.extend_from_slice(ip.payload());
        }
        // Put together again, it is the datagram, checksum and all.
        let udp = UdpPacket::new_checked(&whole[..]).unwrap();
        assert!(udp.verify_checksum(&IpAddress::Ipv4(*from.ip()), &IpAddress::Ipv4(*to.ip())));
        assert_eq!(udp.payload(), &payload[..]);
    }
}
