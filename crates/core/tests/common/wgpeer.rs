//! The "phone" of the WireGuard tests: a second WireGuard endpoint in the test process,
//! made from the profile a real device would scan. Loopback UDP only.
//!
//! [`Link`] is the WireGuard half: it sends and receives whole IP packets.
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

    /// Takes in one datagram from the server, if one comes within `wait`, and runs the
    /// tunnel's timers. What the tunnel decrypts goes to the inbox.
    pub async fn pump(&mut self, wait: Duration) {
        let mut buf = vec![0u8; 2048];
        let mut out = vec![0u8; 2048];
        if let Ok(Ok((n, _))) = tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await {
            let was_response = n == 92 && buf[0] == 2;
            let mut datagram: &[u8] = &buf[..n];
            loop {
                match self.tunn.decapsulate(None, datagram, &mut out) {
                    TunnResult::WriteToNetwork(reply) => {
                        if was_response && datagram.len() == 92 {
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
        if let TunnResult::WriteToNetwork(datagram) = self.tunn.update_timers(&mut out) {
            let datagram = datagram.to_vec();
            self.out(datagram).await;
        }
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
