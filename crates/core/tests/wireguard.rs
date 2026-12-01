//! WireGuard capture (stage 5): the endpoint (task 1), and the network stack behind it with
//! the hand-over to the proxy (task 2). The "phone" is a second WireGuard endpoint in this
//! process, with a TCP/IP stack of its own ([`wgpeer`]); nothing leaves loopback, and the
//! "sites" are servers on 127.0.0.1.

mod common;
#[path = "common/wgpeer.rs"]
mod wgpeer;

use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use wgpeer::{Link, Profile, udp_of, udp_packet};
use geist_core::wg::{Dropped, Endpoint, Peer, PeerId, Peers, WgConfig};

const SITE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const SHORT: Duration = Duration::from_millis(300);
const LONG: Duration = Duration::from_secs(5);

struct Server {
    _tmp: tempfile::TempDir,
    peers: Peers,
    endpoint: Endpoint,
}

impl Server {
    async fn start() -> Server {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("config").join("wireguard.json");
        let peers = Peers::load(&state).unwrap();
        let endpoint = Endpoint::bind(&WgConfig { listen: "127.0.0.1:0".parse().unwrap(), state, host: None }, peers.clone()).await.unwrap();
        Server { _tmp: tmp, peers, endpoint }
    }

    fn profile(&self, name: &str) -> Profile {
        Profile::parse(&self.peers.profile(name, &self.endpoint.local_addr().to_string()).unwrap())
    }

    /// A new peer and the phone that has its profile.
    async fn phone(&self, name: &str) -> (Peer, Link) {
        let peer = self.peers.add(name).unwrap();
        (peer, Link::new(&self.profile(name)).await)
    }

    async fn recv(&mut self, wait: Duration) -> Option<(PeerId, Vec<u8>)> {
        tokio::time::timeout(wait, self.endpoint.recv()).await.ok().flatten()
    }

    /// Waits until the counters of what was dropped say `expected`.
    async fn dropped(&self, expected: impl Fn(&Dropped) -> bool) -> Dropped {
        for _ in 0..100 {
            let dropped = self.endpoint.dropped();
            if expected(&dropped) {
                return dropped;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the counters never said what was expected: {:?}", self.endpoint.dropped());
    }
}

/// One packet up and its answer down: the tunnel works for this phone.
async fn round_trip(server: &mut Server, phone: &mut Link, n: u16) -> PeerId {
    let up = udp_packet(phone.address, 40000 + n, SITE, 9000, format!("up {n}").as_bytes());
    phone.send_ip(&up).await;
    // The phone's side of a handshake, when one is needed, runs while the server is waited for.
    let (id, got) = loop {
        tokio::select! {
            got = server.endpoint.recv() => break got.expect("the endpoint ended"),
            _ = phone.pump(Duration::from_millis(20)) => {}
            _ = tokio::time::sleep(LONG) => panic!("packet {n} did not arrive at the server"),
        }
    };
    assert_eq!(got, up, "packet {n} did not arrive as sent");
    let down = udp_packet(SITE, 9000, phone.address, 40000 + n, format!("down {n}").as_bytes());
    server.endpoint.send(id, &down).await.unwrap();
    assert_eq!(phone.recv_ip(LONG).await.as_deref(), Some(&down[..]), "answer {n} did not arrive at the phone");
    id
}

#[tokio::test]
async fn a_peer_completes_a_handshake_and_packets_pass_both_ways() {
    let mut server = Server::start().await;
    let (peer, mut phone) = server.phone("iPhone").await;
    assert_eq!(server.endpoint.stats().len(), 1);
    assert_eq!(server.endpoint.stats()[0].last_handshake, None, "a handshake before anything was sent");

    let id = round_trip(&mut server, &mut phone, 1).await;
    assert_eq!(id, peer.id());
    round_trip(&mut server, &mut phone, 2).await;
    assert_eq!(phone.handshakes, 1);

    let stats = server.endpoint.stats();
    assert_eq!((stats[0].name.as_str(), stats[0].address, stats[0].id), ("iPhone", peer.address, peer.id()));
    assert!(stats[0].last_handshake.is_some_and(|ago| ago < Duration::from_secs(10)), "{stats:?}");
    assert_eq!(stats[0].endpoint, Some(phone.local_addr()));
    assert_eq!(stats[0].handshakes, 1);
    assert!(stats[0].rx > 0 && stats[0].tx > 0, "{stats:?}");
    assert_eq!(server.endpoint.dropped(), Dropped::default());
    // What the control socket will show is the same thing.
    assert_eq!(server.endpoint.monitor().stats()[0].rx, stats[0].rx);
}

#[tokio::test]
async fn unknown_keys_and_spoofed_sources_are_dropped_silently() {
    let mut server = Server::start().await;
    let (_, mut phone) = server.phone("iPhone").await;
    let (other, mut tablet) = server.phone("iPad").await;
    round_trip(&mut server, &mut phone, 1).await;
    round_trip(&mut server, &mut tablet, 1).await;
    let known = server.profile("iPhone");

    // A key pair the server never made, with everything else right.
    let mut stranger = Link::new(&Profile { private_key: [7; 32], ..known.clone() }).await;
    stranger.send_ip(&udp_packet(known.address, 1, SITE, 2, b"let me in")).await;
    assert_eq!(stranger.last_init.len(), 148, "the stranger sent no handshake");
    assert_eq!(stranger.raw_recv(SHORT).await, None, "a stranger's handshake was answered");
    server.dropped(|d| d.unknown_key == 1).await;

    // Somebody who does not even have the server's public key.
    let mut blind = Link::new(&Profile { server_public: [9; 32], ..known.clone() }).await;
    blind.send_ip(&udp_packet(known.address, 1, SITE, 2, b"let me in")).await;
    assert_eq!(blind.raw_recv(SHORT).await, None, "a handshake for another server's key was answered");
    server.dropped(|d| d.bad_mac == 1).await;

    // The phone's own handshake, recorded and sent again from elsewhere.
    let replayer = Link::new(&known).await;
    replayer.raw_send(&phone.last_init).await;
    assert_eq!(replayer.raw_recv(SHORT).await, None, "a replayed handshake was answered");
    server.dropped(|d| d.replayed == 1).await;

    // Noise, and a data packet for a session nobody has.
    replayer.raw_send(&[0xff; 40]).await;
    let mut data = vec![0u8; 48];
    data[0] = 4;
    data[4..8].copy_from_slice(&0x00ab_cdefu32.to_le_bytes());
    replayer.raw_send(&data).await;
    assert_eq!(replayer.raw_recv(SHORT).await, None, "noise was answered");
    server.dropped(|d| d.malformed == 1 && d.unknown_session == 1).await;

    // A peer that is known, sending as the other peer.
    phone.send_ip(&udp_packet(other.address, 5, SITE, 6, b"I am the iPad")).await;
    assert_eq!(server.recv(SHORT).await, None, "a packet with another peer's source address came through");
    server.dropped(|d| d.spoofed_source == 1).await;
    // IPv6 is not routed.
    let mut v6 = vec![0u8; 48];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&8u16.to_be_bytes());
    phone.send_ip(&v6).await;
    assert_eq!(server.recv(SHORT).await, None, "an IPv6 packet came through");
    let dropped = server.dropped(|d| d.not_ipv4 == 1).await;
    assert_eq!(dropped.total(), 7, "{dropped:?}");

    // None of it cost the peers their tunnels, and the stranger is no peer.
    round_trip(&mut server, &mut phone, 2).await;
    round_trip(&mut server, &mut tablet, 2).await;
    assert_eq!(server.endpoint.stats().len(), 2);
    assert_eq!((phone.handshakes, tablet.handshakes), (1, 1));
}

#[tokio::test]
async fn a_flood_of_handshakes_is_answered_with_cookies_not_with_work() {
    let mut server = Server::start().await;
    let (_, mut phone) = server.phone("iPhone").await;
    round_trip(&mut server, &mut phone, 1).await;
    // Somebody who has the server's public key and no peer's key, as fast as they can.
    let mut stranger = Link::new(&Profile { private_key: [7; 32], ..server.profile("iPhone") }).await;
    for _ in 0..300 {
        stranger.rekey().await;
    }
    // Whatever came back is a cookie reply (type 3, 64 bytes): never a handshake response.
    let mut cookies = 0;
    while let Some(reply) = stranger.raw_recv(SHORT).await {
        assert_eq!((reply.len(), reply[0]), (64, 3), "a stranger got something that is not a cookie");
        cookies += 1;
    }
    let dropped = server.endpoint.dropped();
    assert!(cookies > 0 && dropped.cookies >= cookies, "{cookies} cookies arrived, {dropped:?}");
    // Each of the others was looked at and dropped; none was let in. (Not all 300 need
    // have reached the socket: the system drops what a reader cannot keep up with.)
    assert!(dropped.unknown_key + dropped.cookies <= 300 && dropped.total() == dropped.unknown_key, "{dropped:?}");
    assert!(dropped.unknown_key <= 2 * geist_core::wg::endpoint::HANDSHAKES_PER_SECOND, "{dropped:?}");
    // A peer that has a session does not notice.
    round_trip(&mut server, &mut phone, 2).await;
    assert_eq!(phone.handshakes, 1);
}

#[tokio::test]
async fn a_peer_that_roams_keeps_its_connections() {
    let mut server = Server::start().await;
    let (_, mut phone) = server.phone("iPhone").await;
    round_trip(&mut server, &mut phone, 1).await;
    let before = phone.local_addr();
    assert_eq!(server.endpoint.stats()[0].endpoint, Some(before));

    // In the middle of a stream of packets the phone has another address.
    phone.rebind().await;
    let after = phone.local_addr();
    assert_ne!(before, after);
    // The server follows only when the phone has spoken from there: until then it answers
    // to where it last heard it.
    for n in 2..6 {
        round_trip(&mut server, &mut phone, n).await;
    }
    assert_eq!(server.endpoint.stats()[0].endpoint, Some(after), "the tunnel did not follow the phone");
    assert_eq!(phone.handshakes, 1, "roaming took a new handshake");
    assert_eq!(server.endpoint.stats()[0].handshakes, 1);
    assert_eq!(server.endpoint.dropped(), Dropped::default());
}

#[tokio::test]
async fn rekey_after_the_limit_keeps_the_tunnel_up() {
    let mut server = Server::start().await;
    let (_, mut phone) = server.phone("iPhone").await;
    round_trip(&mut server, &mut phone, 0).await;
    // The phone's rekey limit, shortened to "after every few packets": a new handshake
    // while the old session is still good, as after REKEY_AFTER_TIME.
    for round in 1..=4u16 {
        phone.rekey().await;
        // Packets that are on their way while the keys change still arrive.
        round_trip(&mut server, &mut phone, round * 10).await;
        phone.until_handshakes(u32::from(round) + 1).await;
        for n in 1..4 {
            round_trip(&mut server, &mut phone, round * 10 + n).await;
        }
    }
    assert_eq!(phone.handshakes, 5);
    let stats = server.endpoint.stats();
    assert_eq!(stats[0].handshakes, 5, "{stats:?}");
    assert_eq!(server.endpoint.dropped(), Dropped::default());
}

#[tokio::test]
async fn the_state_file_is_private_and_round_trips() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("config");
    let state = dir.join("wireguard.json");
    let mode = |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    let peers = Peers::load(&state).unwrap();
    let phone = peers.add("iPhone").unwrap();
    let tablet = peers.add("Anna_s iPad 2.0-x").unwrap();
    assert_eq!((phone.address, tablet.address), (Ipv4Addr::new(10, 77, 0, 2), Ipv4Addr::new(10, 77, 0, 3)));
    assert_ne!(phone.public_key, tablet.public_key);
    assert_eq!((mode(&dir), mode(&state)), (0o700, 0o600));
    // Written beside its place and moved there: nothing else is left in the directory.
    let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, ["wireguard.json"]);

    // The file is what the plan says it is.
    let text = std::fs::read_to_string(&state).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["version"], 1);
    assert_eq!(json["subnet"], "10.77.0.0/24");
    assert_eq!(json.as_object().unwrap().keys().collect::<Vec<_>>(), ["version", "server", "subnet", "last_address", "peers"]);
    assert_eq!(json["last_address"], "10.77.0.3", "the address given last: the next is given after it");
    assert_eq!(json["server"].as_object().unwrap().keys().collect::<Vec<_>>(), ["private_key", "public_key"]);
    assert_eq!(json["server"]["public_key"], BASE64.encode(peers.server_public_key()));
    let first = &json["peers"][0];
    assert_eq!(first.as_object().unwrap().keys().collect::<Vec<_>>(), ["name", "private_key", "public_key", "address", "created"]);
    assert_eq!((first["name"].as_str(), first["address"].as_str()), (Some("iPhone"), Some("10.77.0.2")));
    assert_eq!(first["public_key"], BASE64.encode(phone.public_key));
    assert!(time::OffsetDateTime::parse(first["created"].as_str().unwrap(), &time::format_description::well_known::Rfc3339).is_ok(), "{first}");
    for key in [&json["server"]["private_key"], &first["private_key"]] {
        assert_eq!(BASE64.decode(key.as_str().unwrap()).unwrap().len(), 32);
    }

    // Nothing that is printed of the state holds a private key.
    let shown = format!("{peers:?} {phone:?} {:?}", peers.list());
    for secret in [json["server"]["private_key"].as_str().unwrap(), first["private_key"].as_str().unwrap()] {
        assert!(!shown.contains(secret), "a private key in {shown}");
    }

    // Read again, it is the same state, and the profile of a peer is the same text.
    let profile = peers.profile("iPhone", "192.0.2.1:51820").unwrap();
    drop(peers);
    // A file somebody opened to others is closed to them again.
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();
    let again = Peers::load(&state).unwrap();
    assert_eq!(mode(&state), 0o600);
    let listed = again.list();
    assert_eq!(listed.iter().map(|p| (p.name.as_str(), p.address, p.public_key, p.created.as_str())).collect::<Vec<_>>(), [
        ("iPhone", phone.address, phone.public_key, phone.created.as_str()),
        ("Anna_s iPad 2.0-x", tablet.address, tablet.public_key, tablet.created.as_str()),
    ]);
    assert_eq!(again.server_public_key().to_vec(), BASE64.decode(json["server"]["public_key"].as_str().unwrap()).unwrap());
    assert_eq!(again.profile("iPhone", "192.0.2.1:51820").unwrap(), profile);
    assert_eq!(std::fs::read_to_string(&state).unwrap(), text, "loading changed the file");

    // Names are one per peer and fit on a line. An address that became free is not given
    // again while the network has others never given: what a session recorded from it stays
    // the device's that had it.
    // (1 to 32 of letters, digits, space, `.`, `_` and `-`: nothing a terminal, a page or a
    // file name could take for anything but a name.)
    for bad in ["iPhone", "", "  ", " iPad", "iPad ", "two\nlines", &"x".repeat(200), &"x".repeat(33), "Anna's iPad", "a/b", "<b>", "caf\u{e9}", "a\u{1b}[2J"] {
        let refused = again.add(bad).expect_err("a name that must be refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput, "{bad:?}: {refused}");
    }
    assert!(again.remove("iPhone").unwrap());
    assert!(!again.remove("iPhone").unwrap());
    assert_eq!(again.profile("iPhone", "192.0.2.1:51820"), None);
    assert_eq!(again.add("Pixel").unwrap().address, Ipv4Addr::new(10, 77, 0, 4));
    assert_eq!(again.add(&"x".repeat(32)).unwrap().address, Ipv4Addr::new(10, 77, 0, 5));
    assert!(again.remove(&"x".repeat(32)).unwrap());
    // Also after the state is read again.
    let reread = Peers::load(&state).unwrap();
    assert_eq!(reread.add("Fresh").unwrap().address, Ipv4Addr::new(10, 77, 0, 6));
    assert_eq!(Peers::load(&state).unwrap().list().iter().map(|p| p.name.clone()).collect::<Vec<_>>(), ["Anna_s iPad 2.0-x", "Pixel", "Fresh"]);

    // A file that is not the state is an error that names the file and shows nothing of it.
    std::fs::write(&state, format!("{{\"version\":1,\"server\":{{\"private_key\":\"{}\"", "c2VjcmV0")).unwrap();
    let broken = Peers::load(&state).map(|_| ()).expect_err("half a file was read as the state");
    assert!(broken.to_string().contains("wireguard.json") && !broken.to_string().contains("c2VjcmV0"), "{broken}");
}

/// When every address has been given once, the next device gets the lowest one that is
/// free again (and a state file of an earlier version, which does not say which address
/// was given last, goes on after the highest one in use).
#[tokio::test]
async fn addresses_are_given_in_turn_and_again_only_when_every_one_was() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("wireguard.json");
    let peers = Peers::load(&state).unwrap();
    for n in 2..=254u8 {
        assert_eq!(peers.add(&format!("d{n}")).unwrap().address, Ipv4Addr::new(10, 77, 0, n));
    }
    assert!(peers.add("one too many").is_err());
    assert!(peers.remove("d40").unwrap() && peers.remove("d7").unwrap());
    assert_eq!(peers.add("wraps").unwrap().address, Ipv4Addr::new(10, 77, 0, 7));
    assert_eq!(peers.add("and on").unwrap().address, Ipv4Addr::new(10, 77, 0, 40));

    let old = tmp.path().join("old.json");
    let peers = Peers::load(&old).unwrap();
    peers.add("a").unwrap();
    peers.add("b").unwrap();
    peers.add("c").unwrap();
    assert!(peers.remove("c").unwrap());
    let mut json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&old).unwrap()).unwrap();
    json.as_object_mut().unwrap().remove("last_address");
    std::fs::write(&old, json.to_string()).unwrap();
    assert_eq!(Peers::load(&old).unwrap().add("d").unwrap().address, Ipv4Addr::new(10, 77, 0, 4));
}

#[tokio::test]
async fn a_removed_peer_is_cut_off_at_once() {
    let mut server = Server::start().await;
    let (peer, mut phone) = server.phone("iPhone").await;
    let (_, mut tablet) = server.phone("iPad").await;
    let id = round_trip(&mut server, &mut phone, 1).await;
    round_trip(&mut server, &mut tablet, 1).await;

    assert!(server.peers.remove("iPhone").unwrap());
    // Its session was good a moment ago; the very next packet is not taken any more.
    phone.send_ip(&udp_packet(peer.address, 1, SITE, 2, b"still here?")).await;
    assert_eq!(server.recv(SHORT).await, None, "a removed peer's packet came through");
    server.dropped(|d| d.unknown_session == 1).await;
    // Nothing is sent to it, and a new handshake of its own is a stranger's.
    assert!(server.endpoint.send(id, &udp_packet(SITE, 2, peer.address, 1, b"no")).await.is_err());
    phone.rekey().await;
    assert_eq!(phone.raw_recv(SHORT).await, None, "a removed peer's handshake was answered");
    server.dropped(|d| d.unknown_key == 1).await;
    assert_eq!(server.endpoint.stats().iter().map(|s| s.name.clone()).collect::<Vec<_>>(), ["iPad"]);
    // The other peer is not touched.
    round_trip(&mut server, &mut tablet, 2).await;
    assert_eq!(tablet.handshakes, 1);
}

#[tokio::test]
async fn a_profile_parses_back_to_the_peer_it_was_made_for() {
    let mut server = Server::start().await;
    let peer = server.peers.add("iPhone").unwrap();
    let endpoint = server.endpoint.local_addr();
    let text = server.peers.profile("iPhone", &endpoint.to_string()).unwrap();

    // Line for line what the plan fixes; the keys are the only things that vary.
    let lines: Vec<&str> = text.lines().collect();
    let key_of = |line: &str, name: &str| line.strip_prefix(&format!("{name} = ")).unwrap_or_else(|| panic!("{line:?} is not {name}")).to_string();
    let (private, public) = (key_of(lines[1], "PrivateKey"), key_of(lines[6], "PublicKey"));
    assert_eq!(
        text,
        format!(
            "[Interface]\nPrivateKey = {private}\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n\n[Peer]\nPublicKey = {public}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
        )
    );

    let profile = Profile::parse(&text);
    assert_eq!(profile.public_key(), peer.public_key, "the profile's private key is not this peer's");
    assert_eq!(profile.server_public, server.peers.server_public_key());
    assert_eq!((profile.address, profile.dns, profile.endpoint), (peer.address, Ipv4Addr::new(10, 77, 0, 1), endpoint));
    assert_eq!((profile.allowed_ips.as_str(), profile.keepalive), ("0.0.0.0/0", 25));
    assert_eq!(server.peers.profile("nobody", &endpoint.to_string()), None);

    // And a device that has nothing but that text is this peer.
    let mut phone = Link::new(&profile).await;
    assert_eq!(round_trip(&mut server, &mut phone, 1).await, peer.id());
    let (src, _, dst, _, payload) = udp_of(&udp_packet(profile.address, 1, SITE, 2, b"x"));
    assert_eq!((src, dst, payload), (peer.address, SITE, b"x".to_vec()));
}

// ---------------------------------------------------------------------------------------
// Task 2: the network stack and the hand-over.

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use wgpeer::{DEFAULT_MTU, Phone, PhoneStream, Shim, Weather};
use geist_core::{Config, LocalTargets};

/// A proxy with a WireGuard endpoint, and one peer, "iPhone".
struct Tunnel {
    proxy: common::TestProxy,
    peers: Peers,
    /// Where the endpoint listens.
    addr: SocketAddr,
}

impl Tunnel {
    /// The sites of these tests are on 127.0.0.1, which a peer is refused by default:
    /// local targets are allowed here, and the test of the rule switches that off again.
    async fn start(configure: impl FnOnce(&mut Config)) -> Tunnel {
        let proxy = common::start_proxy(|cfg| {
            cfg.wireguard = Some(WgConfig { listen: "127.0.0.1:0".parse().unwrap(), state: cfg.ca_dir.join("wireguard.json"), host: None });
            cfg.local_targets = LocalTargets::Always;
            configure(cfg);
        })
        .await;
        let stack = proxy.running().wireguard().expect("WireGuard was asked for");
        let (peers, addr) = (stack.monitor().peers().clone(), stack.monitor().addr());
        peers.add("iPhone").unwrap();
        Tunnel { proxy, peers, addr }
    }

    fn stack(&self) -> Arc<geist_core::wg::Stack> {
        self.proxy.running().wireguard().unwrap()
    }

    /// The phone that scanned the profile of `name`, reaching the server at `via`.
    async fn phone_via(&self, name: &str, via: SocketAddr, mtu: usize) -> Phone {
        Phone::join(&Profile::parse(&self.peers.profile(name, &via.to_string()).unwrap()), mtu).await
    }

    async fn phone(&self) -> Phone {
        self.phone_via("iPhone", self.addr, DEFAULT_MTU).await
    }

    /// The lines of the index that are of `kind`, as they are now.
    fn lines(&self, kind: &str) -> Vec<serde_json::Value> {
        let index = std::fs::read_to_string(self.proxy.session_dir().join("index.jsonl")).unwrap();
        index.lines().filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok()).filter(|line| line["kind"] == kind).collect()
    }

    /// Waits until `said` is true of the stack's counters.
    async fn stats(&self, said: impl Fn(&geist_core::wg::StackStats) -> bool) -> geist_core::wg::StackStats {
        for _ in 0..250 {
            let stats = self.stack().stats();
            if said(&stats) {
                return stats;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the stack's counters never said what was expected: {:?}", self.stack().stats());
    }
}

/// One HTTP/1 request on a connection, and its response.
async fn http_get<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(io: IO, host: &str, path: &str) -> common::RawResponse {
    let mut io = BufReader::new(io);
    io.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    tokio::time::timeout(LONG * 4, common::read_response(&mut io, "GET")).await.expect("no response through the tunnel").unwrap()
}

/// A "site" that is not HTTP: it sends `down` to whoever connects, expects as many bytes
/// as `up` back, and reports what it got.
async fn raw_site(down: Vec<u8>, up_len: usize) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let (addr, arriving, _) = raw_site_counting(down, up_len).await;
    (addr, arriving)
}

/// [`raw_site`], and how many bytes of requests it has read so far.
async fn raw_site_counting(down: Vec<u8>, up_len: usize) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>, impl Fn() -> u64) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (got, arriving) = tokio::sync::mpsc::unbounded_channel();
    let read_so_far = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counting = read_so_far.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (down, got, counting) = (down.clone(), got.clone(), counting.clone());
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.into_split();
                let sending = tokio::spawn(async move {
                    let _ = w.write_all(&down).await;
                    w
                });
                let mut up = vec![0u8; up_len];
                let mut at = 0;
                while at < up_len {
                    match r.read(&mut up[at..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            at += n;
                            counting.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
                let _ = got.send(if at == up_len { up } else { Vec::new() });
                // Open until the other side closes.
                let _w = sending.await;
                let _ = r.read(&mut [0u8; 1]).await;
            });
        }
    });
    (addr, arriving, move || read_so_far.load(Ordering::Relaxed))
}

/// Sends `up` and reads `down_len` bytes, both at once, as two apps' worth of traffic.
async fn both_ways(stream: PhoneStream, up: Vec<u8>, down_len: usize) -> (Vec<u8>, PhoneStream) {
    let (mut r, mut w) = tokio::io::split(stream);
    let sending = tokio::spawn(async move {
        w.write_all(&up).await.unwrap();
        w
    });
    let mut down = vec![0u8; down_len];
    r.read_exact(&mut down).await.unwrap();
    let w = sending.await.unwrap();
    (down, r.unsplit(w))
}

/// Bytes that are the same on every run and are not the start of TLS or of HTTP.
fn payload(len: usize, salt: u8) -> Vec<u8> {
    let mut bytes = common::noise(len);
    bytes.iter_mut().for_each(|b| *b = b.wrapping_add(salt));
    bytes[0] = 0;
    bytes
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_http_request_through_the_tunnel_is_recorded() {
    let origin = common::origin_raw_h1();
    let tunnel = Tunnel::start(|_| {}).await;
    let phone = tunnel.phone().await;

    // The app knows nothing of a proxy: it connects to the site's address and asks.
    let stream = phone.connect(origin.addr).await;
    let res = http_get(stream, "site.test", "/hello").await;
    assert_eq!((res.status, &res.body[..]), (200, &b"ok"[..]));

    let entries = tunnel.proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["status"].as_u64(), line["method"].as_str()), (Some("http"), Some(200), Some("GET")), "{line}");
    assert_eq!(line["url"], origin.url("/hello").as_str());
    // The client is the phone, by its address in the tunnel.
    assert!(line["client"].as_str().unwrap().starts_with(&format!("{}:", phone.address)), "{line}");
    let seen = origin.seen();
    assert_eq!((seen.len(), seen[0].target.as_str(), seen[0].header("host")), (1, "/hello", Some(&b"site.test"[..])));
    assert_eq!(tunnel.stack().stats().tcp_accepted, 1);
    assert_eq!(phone.handshakes(), 1);
}

/// `--allow` names the clients from the network the proxy's ports serve. A device comes
/// through the WireGuard endpoint, which takes only the peers whose keys it made: it is
/// served whatever the list says, and so is a client on this machine.
#[tokio::test(flavor = "multi_thread")]
async fn loopback_and_devices_are_never_refused_by_allow() {
    let origin = common::origin_raw_h1();
    // A list that holds neither the device's address in the tunnel nor this machine.
    let tunnel = Tunnel::start(|cfg| cfg.allow = vec![geist_core::access::Cidr::parse("192.0.2.0/24").unwrap()]).await;
    let phone = tunnel.phone().await;
    let res = http_get(phone.connect(origin.addr).await, "site.test", "/device").await;
    assert_eq!((res.status, &res.body[..]), (200, &b"ok"[..]));
    let res = common::raw_exchange(tunnel.proxy.addr, "GET", format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.url("/here"), origin.authority()).as_bytes()).await;
    assert_eq!(res.status, 200);
    let entries = tunnel.proxy.entries(2).await;
    assert!(entries.iter().any(|entry| entry.json["client"].as_str().unwrap().starts_with(&format!("{}:", phone.address))), "{entries:#?}");
    let targets: Vec<String> = origin.seen().iter().map(|seen| seen.target.clone()).collect();
    assert_eq!(targets, ["/device", "/here"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_https_request_through_the_tunnel_is_intercepted_and_recorded() {
    let origin = common::origin_tls(&["http/1.1"]);
    let tunnel = Tunnel::start(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let phone = tunnel.phone().await;

    // The device trusts the proxy's CA and nothing else: the certificate it is shown for
    // `localhost` is the proxy's.
    let stream = phone.connect(origin.addr).await;
    let tls = common::tls_connect(stream, &tunnel.proxy.ca_pem(), "localhost", &["http/1.1"]).await.expect("the proxy did not terminate TLS");
    let res = http_get(tls, "localhost", "/secure").await;
    assert_eq!((res.status, &res.body[..]), (200, &b"ok"[..]));

    let entries = tunnel.proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["status"].as_u64()), (Some("http"), Some(200)), "{line}");
    // Named by the ClientHello, sent to the address the device chose.
    assert_eq!(line["url"], format!("https://localhost:{}/secure", origin.addr.port()).as_str());
    assert_eq!(line["host"], "localhost");
    assert_eq!(origin.seen()[0].target, "/secure");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passthrough_host_is_tunnelled() {
    let origin = common::origin_tls(&["http/1.1"]);
    let tunnel = Tunnel::start(|cfg| cfg.passthrough = vec!["localhost".to_string()]).await;
    let phone = tunnel.phone().await;

    // The device trusts the site's own CA and not the proxy's: only the site's own
    // certificate gets this handshake through.
    let stream = phone.connect(origin.addr).await;
    let tls = common::tls_connect(stream, &origin.root_pem, "localhost", &["http/1.1"]).await.expect("the tunnel was not passed through");
    let res = http_get(tls, "localhost", "/pinned").await;
    assert_eq!(res.status, 200);
    assert_eq!(origin.seen()[0].target, "/pinned");

    let entries = tunnel.proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["reason"].as_str()), (Some("tunnel"), Some("passthrough")), "{line}");
    assert_eq!(line["host"], origin.addr.to_string().as_str());
    assert!(line["up_bytes"].as_u64().unwrap() > 0 && line["down_bytes"].as_u64().unwrap() > 0, "{line}");
}

/// A device's mail app: the server speaks first (SMTP's `220`). The greeting reaches the
/// phone within two seconds, not after the proxy's patience with a silent client.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_speaks_first_is_heard_at_once_through_the_tunnel() {
    let site = common::speaking_site(b"220 ready ESMTP\r\n").await;
    let tunnel = Tunnel::start(|_| {}).await;
    let phone = tunnel.phone().await;
    let mut stream = phone.connect(site.addr).await;
    let began = std::time::Instant::now();
    let mut greeting = [0u8; 17];
    tokio::time::timeout(LONG * 2, stream.read_exact(&mut greeting)).await.expect("no greeting within 10 s").unwrap();
    assert!(began.elapsed() < Duration::from_secs(2), "the greeting came after {:?}", began.elapsed());
    assert_eq!(&greeting, b"220 ready ESMTP\r\n");
    stream.write_all(b"QUIT\r\n").await.unwrap();
    site.until(1, |got| got[0] == b"QUIT\r\n").await;
    drop(stream);
    let line = &tunnel.proxy.entries(1).await[0].json;
    assert_eq!(line["kind"], "tunnel", "{line}");
    assert!(line["reason"].as_str().unwrap().contains("server spoke first"), "{line}");
}

#[tokio::test(flavor = "multi_thread")]
async fn streams_survive_loss_reordering_and_duplication() {
    const MIB: usize = 1024 * 1024;
    // How long a stream may make no progress at all before it is taken to have stalled:
    // more than three of the longest retransmission timeouts of the TCP in use (60 s).
    // On this network the timeout backs off to that often: a retransmission that is lost
    // again then costs a minute. (Each such round still moves the stream on.)
    const STALL: Duration = Duration::from_secs(200);
    let (up, down) = (payload(MIB, 1), payload(MIB, 2));
    let (site, mut got, at_site_now) = raw_site_counting(down.clone(), MIB).await;
    let tunnel = Tunnel::start(|_| {}).await;
    // 5 % lost, 5 % twice, and what is held back arrives up to three datagrams late —
    // each way, from the first handshake message on.
    // The same seed is the same decisions on every run; another can be tried by hand.
    let seed = std::env::var("GEIST_WG_SEED").ok().and_then(|seed| seed.parse().ok()).unwrap_or(0x5eed_0001);
    let shim = Shim::start(tunnel.addr, Weather { seed, loss: 50, duplication: 50, reordering: 50, largest: None }).await;
    let phone = tunnel.phone_via("iPhone", shim.addr, DEFAULT_MTU).await;

    // One megabyte down, then one up, as a large response and a large request are: one
    // way at a time. (Both at once would be a test of something else. The TCP of the
    // stack in use counts only ACKs without data as duplicates, so with bulk data both
    // ways at once no loss is ever repaired before a retransmission timeout of a second
    // or more: correct, and minutes long.) What is waited for is progress, not an end by
    // a given time: on this network a transfer takes from under a minute to several.
    let mut stream = phone.connect_within(site, Duration::from_secs(60)).await.expect("no connection through the bad network");
    stream.write_all(&up[..16]).await.unwrap();
    let mut arrived = Vec::with_capacity(MIB);
    let mut buf = vec![0u8; 64 * 1024];
    while arrived.len() < MIB {
        let want = (MIB - arrived.len()).min(buf.len());
        let n = tokio::time::timeout(STALL, stream.read(&mut buf[..want])).await.expect("the download stalled: nothing came for longer than three of the longest retransmission timeouts").unwrap();
        assert!(n > 0, "the download ended after {} bytes", arrived.len());
        arrived.extend_from_slice(&buf[..n]);
    }
    assert!(arrived == down, "what the site sent did not arrive whole and in order");
    let mut sent = 16;
    while sent < MIB {
        sent += tokio::time::timeout(STALL, stream.write(&up[sent..])).await.expect("the upload stalled: nothing was taken for longer than three of the longest retransmission timeouts").unwrap();
    }
    // What is still on its way, as the site takes it.
    let (mut seen, mut moved) = (at_site_now(), std::time::Instant::now());
    let at_site = loop {
        if let Ok(whole) = tokio::time::timeout(Duration::from_secs(1), got.recv()).await {
            break whole.unwrap();
        }
        if at_site_now() != seen {
            (seen, moved) = (at_site_now(), std::time::Instant::now());
        }
        assert!(moved.elapsed() < STALL, "the upload stalled at the site after {seen} bytes");
    };
    assert!(at_site == up, "what the phone sent did not arrive whole and in order ({} bytes)", at_site.len());

    // The network was as bad as it was meant to be.
    let count = |n: &std::sync::atomic::AtomicU64| n.load(Ordering::Relaxed);
    let (passed, lost, duplicated, reordered) = (count(&shim.stats.passed), count(&shim.stats.lost), count(&shim.stats.duplicated), count(&shim.stats.reordered));
    assert!(passed > 1500 && lost > 30 && duplicated > 30 && reordered > 30, "passed {passed}, lost {lost}, duplicated {duplicated}, reordered {reordered}");
    // What WireGuard was shown twice it dropped; nothing else was wrong with any datagram.
    let dropped = tunnel.stack().monitor().dropped();
    assert!(dropped.replayed > 0 && dropped.total() == dropped.replayed, "{dropped:?}");

    // The phone closes; once the proxy has its FIN (the phone sees it acknowledged — on
    // this network that can take a retransmission or two), the proxy ends the tunnel and
    // writes its record, at once.
    stream.shutdown().await.unwrap();
    let closing = std::time::Instant::now();
    while matches!(stream.state(), smoltcp::socket::tcp::State::Established | smoltcp::socket::tcp::State::FinWait1) {
        assert!(closing.elapsed() < STALL, "the phone's FIN was not acknowledged: {}", stream.state());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let acknowledged = std::time::Instant::now();
    let mut lines = Vec::new();
    while acknowledged.elapsed() < Duration::from_secs(10) {
        lines = tunnel.lines("tunnel");
        if !lines.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(lines.len(), 1, "the tunnel did not end once the proxy had the phone's FIN: {lines:?}");
    let line = &lines[0];
    assert_eq!((line["up_bytes"].as_u64(), line["down_bytes"].as_u64()), (Some(MIB as u64), Some(MIB as u64)), "{line}");
    drop(stream);
}

#[tokio::test(flavor = "multi_thread")]
async fn large_transfers_work_at_a_small_path_mtu() {
    const LEN: usize = 768 * 1024;
    let (up, down) = (payload(LEN, 3), payload(LEN, 4));
    let (site, mut got) = raw_site(down.clone(), LEN).await;
    let tunnel = Tunnel::start(|_| {}).await;
    // A path that carries IP packets of 1340 bytes and no longer (a WireGuard datagram of
    // 1312: the proxy's tunnel MTU of 1280 and WireGuard's 32), while the phone's
    // interface has the default MTU of 1420 and would fill it: 1452 bytes a datagram.
    let largest = geist_core::wg::TUNNEL_MTU + 32;
    let shim = Shim::start(tunnel.addr, Weather { largest: Some(largest), ..Weather::default() }).await;
    let phone = tunnel.phone_via("iPhone", shim.addr, DEFAULT_MTU).await;

    let stream = phone.connect(site).await;
    let (arrived, stream) = tokio::time::timeout(Duration::from_secs(60), both_ways(stream, up.clone(), LEN)).await.expect("the transfer stalled: segments longer than the path carries");
    assert!(arrived == down, "the download did not arrive whole");
    let at_site = tokio::time::timeout(Duration::from_secs(60), got.recv()).await.expect("the upload stalled").unwrap();
    assert!(at_site == up, "the upload did not arrive whole");
    drop(stream);
    // Not one datagram was too long for the path, either way: the phone was told the
    // segment size in the proxy's SYN-ACK and kept to it, and so did the proxy.
    assert_eq!(shim.stats.too_long.load(Ordering::Relaxed), 0);
    assert!(shim.stats.passed.load(Ordering::Relaxed) > 1000);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_cannot_take_all_connection_slots() {
    let origin = common::origin_raw_h1();
    let (site, _got) = raw_site(Vec::new(), 1).await;
    // Six places in all: a peer's share is three. (One of the six is the listener's own,
    // as ever: it holds the place of the client it will accept next.)
    let tunnel = Tunnel::start(|cfg| cfg.limits.max_connections = 6).await;
    let phone = tunnel.phone().await;
    let local_client = || async {
        let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.url("/local"), origin.authority());
        tokio::time::timeout(LONG, common::raw_exchange(tunnel.proxy.addr, "GET", request.as_bytes())).await.expect("a client of the proxy's own port was not served").status
    };

    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(phone.connect(site).await);
    }
    // The fourth gets no answer, however often its SYN is sent: not a refusal, a wait.
    let fourth = phone.connect_within(site, Duration::from_millis(1500)).await;
    assert_eq!(fourth.err().map(|e| e.kind()), Some(std::io::ErrorKind::TimedOut));
    let stats = tunnel.stats(|s| s.tcp_waiting >= 1).await;
    assert_eq!((stats.tcp_accepted, tunnel.stack().connections()), (3, 3), "{stats:?}");

    // The proxy's other clients are served meanwhile: the other places are theirs to take.
    for _ in 0..3 {
        assert_eq!(local_client().await, 200);
    }
    // A second device has its own share, as far as there are places…
    tunnel.peers.add("iPad").unwrap();
    let tablet = tunnel.phone_via("iPad", tunnel.addr, DEFAULT_MTU).await;
    held.push(tablet.connect(site).await);
    held.push(tablet.connect(site).await);
    // …and with that the proxy is full: the limit holds for all peers together, and the
    // listener's place is not theirs.
    assert_eq!(tablet.connect_within(site, Duration::from_millis(1500)).await.err().map(|e| e.kind()), Some(std::io::ErrorKind::TimedOut));
    assert_eq!(tunnel.stack().connections(), 5);
    assert_eq!(local_client().await, 200);

    // A place that is given back is taken by the next connection that asks.
    held.remove(0);
    let again = phone.connect_within(site, Duration::from_secs(20)).await.expect("a place that was given back was not given again");
    // The phone has its SYN-ACK; the proxy counts the connection once the phone's ACK of it
    // has been taken in, a moment later: waited for, not read at once.
    tunnel.stats(|s| s.tcp_accepted == 6).await;
    drop((held, again));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_syn_flood_takes_its_peers_share_and_no_more_and_is_cleared_away() {
    let origin = common::origin_raw_h1();
    // Eight places: a peer's share is four. A connection may stay half open for half a second.
    let tunnel = Tunnel::start(|cfg| {
        cfg.limits.max_connections = 8;
        cfg.limits.handshake = Duration::from_millis(500);
    })
    .await;
    // A device that sends SYNs and never goes on with any of them: a link without a
    // TCP/IP stack, so that nothing answers what the proxy sends back.
    let mut flooder = Link::new(&Profile::parse(&tunnel.peers.profile("iPhone", &tunnel.addr.to_string()).unwrap())).await;
    // First a SYN that is damaged: it is not answered, and nothing is left listening in
    // its name for somebody else's SYN to the same address.
    let mut damaged = wgpeer::syn_packet(flooder.address, 9_999, SITE, 443);
    *damaged.last_mut().unwrap() ^= 0xff;
    flooder.send_ip(&damaged).await;
    flooder.until_handshakes(1).await;
    assert_eq!(flooder.recv_ip(SHORT).await, None, "a SYN with a wrong checksum was answered");
    assert_eq!(tunnel.stack().connections(), 0, "a socket was left behind for a SYN that was not taken");
    for port in 0..200u16 {
        flooder.send_ip(&wgpeer::syn_packet(flooder.address, 10_000 + port, SITE, 443)).await;
    }
    // Four of them have a socket, each answered with a SYN-ACK; the rest are not answered.
    let stats = tunnel.stats(|s| s.tcp_waiting == 196).await;
    assert_eq!((stats.tcp_accepted, tunnel.stack().connections()), (0, 4), "{stats:?}");
    let mut answered = 0;
    while let Some(packet) = flooder.recv_ip(SHORT / 3).await {
        let ip = smoltcp::wire::Ipv4Packet::new_checked(&packet[..]).unwrap();
        let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn() && tcp.ack() && ip.src_addr() == SITE && tcp.src_port() == 443, "not a SYN-ACK from the site's address");
        // The segment size the device is told: the tunnel's MTU less the two headers.
        assert_eq!(tcp.options().first().copied(), Some(2), "the SYN-ACK does not begin with its MSS option");
        assert_eq!(usize::from(u16::from_be_bytes([tcp.options()[2], tcp.options()[3]])), geist_core::wg::TUNNEL_MTU - 40);
        answered += 1;
    }
    assert_eq!(answered, 4);
    // Everybody else is served as if nothing were happening.
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.url("/meanwhile"), origin.authority());
    assert_eq!(common::raw_exchange(tunnel.proxy.addr, "GET", request.as_bytes()).await.status, 200);
    // The half-open connections are given up, and their places are free again.
    let stats = tunnel.stats(|s| s.tcp_half_open_ended == 4).await;
    assert_eq!(stats.tcp_accepted, 0);
    for _ in 0..100 {
        if tunnel.stack().connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(tunnel.stack().connections(), 0);
    assert!(tunnel.proxy.entries(1).await[0].line.contains("/meanwhile"), "a connection that never came up left a record");
}

#[tokio::test(flavor = "multi_thread")]
async fn local_targets_are_refused_to_a_peer_by_default() {
    let origin = common::origin_raw_h1();
    let (site, mut got) = raw_site(b"secret".to_vec(), 4).await;
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(echo_addr) = echo.local_addr().unwrap() else { unreachable!() };
    // The default: local targets only for clients on this machine. A peer is not one,
    // wherever its packets come from.
    let tunnel = Tunnel::start(|cfg| cfg.local_targets = LocalTargets::default()).await;
    let phone = tunnel.phone().await;

    // HTTP to this machine's own service: answered by the proxy, not sent on.
    let res = http_get(phone.connect(origin.addr).await, "localhost", "/admin").await;
    assert_eq!(res.status, 403, "{}", res.head);
    // Something that is not HTTP: the tunnel is not opened.
    let mut stream = phone.connect(site).await;
    stream.write_all(b"\0hey").await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(LONG, stream.read_to_end(&mut rest)).await.expect("the refused tunnel stayed open");
    assert!(rest.is_empty(), "a peer read {rest:?} from a service on this machine's loopback");
    // UDP: dropped.
    phone.udp_send(4000, echo_addr, b"hello");
    tunnel.stats(|s| s.udp_dropped == 1 && s.udp_flows == 0).await;

    let entries = tunnel.proxy.entries(2).await;
    assert!(entries.iter().all(|e| e.line.contains("local target refused")), "{entries:#?}");
    assert_eq!(origin.connections(), 0, "the proxy connected to the local service for a peer");
    assert!(got.try_recv().is_err(), "the proxy connected to the local service for a peer");
    let mut buf = [0u8; 16];
    assert!(tokio::time::timeout(SHORT, echo.recv_from(&mut buf)).await.is_err(), "a peer's datagram reached a local service");
}

/// A connection the proxy has let go of (a `Connection: close` response written whole, the
/// stream dropped) still delivers what is in its transmit buffer to a device that is slow to
/// take it — an app that is suspended for a while — and then closes with a FIN; it is not
/// reset after a few seconds with the tail undelivered.
#[tokio::test(flavor = "multi_thread")]
async fn a_released_stream_is_delivered_whole_to_a_slow_reader() {
    const LEN: usize = 100 * 1024;
    let origin = common::origin_raw_h1();
    let body = payload(LEN, 3);
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\nConnection: close\r\n\r\n").into_bytes();
    response.extend_from_slice(&body);
    origin.respond_with(response);
    let tunnel = Tunnel::start(|_| {}).await;
    let phone = tunnel.phone().await;
    let mut stream = phone.connect(origin.addr).await;
    stream.write_all(format!("GET /slow HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    // The app reads nothing for a while: its window closes, the rest waits in the proxy's
    // transmit buffer, and the proxy has let go of the stream.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let mut got = Vec::new();
    tokio::time::timeout(LONG * 4, stream.read_to_end(&mut got)).await.expect("the stream neither ended nor was delivered").expect("the stream was reset");
    let at = got.windows(4).position(|w| w == b"\r\n\r\n").expect("no head") + 4;
    assert_eq!(got.len() - at, LEN, "the tail of the body was lost");
    assert!(got[at..] == body[..]);
}

/// This Mac's own address on the network is a local target for a device like loopback is:
/// what listens on every interface here is not the device's to reach. Refused before any
/// connection is made (nothing listens on port 9 of it, and nothing is opened there).
#[tokio::test(flavor = "multi_thread")]
async fn this_macs_own_address_is_a_local_target_for_a_peer() {
    let Some(std::net::IpAddr::V4(own)) = geist_core::wg::default_host() else {
        eprintln!("skipped: this machine has no IPv4 address with a default route to try");
        return;
    };
    let target = SocketAddrV4::new(own, 9);
    let tunnel = Tunnel::start(|cfg| cfg.local_targets = LocalTargets::default()).await;
    let phone = tunnel.phone().await;

    // Not HTTP: the tunnel is not opened.
    let mut stream = phone.connect(SocketAddr::V4(target)).await;
    stream.write_all(b"\0hey").await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(LONG, stream.read_to_end(&mut rest)).await.expect("the refused tunnel stayed open");
    assert!(rest.is_empty(), "{rest:?}");
    // HTTP: answered by the proxy.
    let res = http_get(phone.connect(SocketAddr::V4(target)).await, &own.to_string(), "/").await;
    assert_eq!(res.status, 403, "{}", res.head);
    // UDP: dropped.
    phone.udp_send(4100, target, b"hello");
    tunnel.stats(|s| s.udp_dropped == 1 && s.udp_flows == 0).await;

    let entries = tunnel.proxy.entries(2).await;
    assert!(entries.iter().all(|e| e.line.contains("local target refused")), "{entries:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_is_forwarded_and_counted() {
    // A UDP "site" that answers every datagram with itself, reversed; a long one with
    // three thousand bytes.
    let site = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(site_addr) = site.local_addr().unwrap() else { unreachable!() };
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((len, from)) = site.recv_from(&mut buf).await {
            let answer: Vec<u8> = if &buf[..len] == b"long" { payload(3000, 9) } else { buf[..len].iter().rev().copied().collect() };
            let _ = site.send_to(&answer, from).await;
        }
    });
    let tunnel = Tunnel::start(|_| {}).await;
    let phone = tunnel.phone().await;

    for (n, text) in [&b"one"[..], b"two", b"three"].into_iter().enumerate() {
        phone.udp_send(5000, site_addr, text);
        let answer = phone.recv_other(LONG).await.unwrap_or_else(|| panic!("no answer to datagram {n}"));
        // The answer comes from the site's address to the port the app sent from, untouched.
        let (from, from_port, to, to_port, got) = udp_of(&answer);
        assert_eq!((from, from_port, to, to_port), (*site_addr.ip(), site_addr.port(), phone.address, 5000));
        assert_eq!(got, text.iter().rev().copied().collect::<Vec<u8>>());
    }
    // Another port of the app's is another flow.
    phone.udp_send(5001, site_addr, b"other");
    assert_eq!(udp_of(&phone.recv_other(LONG).await.expect("no answer on the second flow")).3, 5001);
    // An answer longer than a packet of the tunnel arrives in fragments that fit it.
    phone.udp_send(5000, site_addr, b"long");
    let mut whole = Vec::new();
    loop {
        let piece = phone.recv_other(LONG).await.expect("a fragment is missing");
        assert!(piece.len() <= geist_core::wg::TUNNEL_MTU, "a packet of {} bytes", piece.len());
        let ip = smoltcp::wire::Ipv4Packet::new_checked(&piece[..]).unwrap();
        assert_eq!(usize::from(ip.frag_offset()), whole.len());
        whole.extend_from_slice(ip.payload());
        if !ip.more_frags() {
            break;
        }
    }
    assert!(whole[8..] == payload(3000, 9)[..], "the long answer did not arrive whole");

    // To the tunnel's own network nothing is forwarded, and the server answers a ping.
    phone.udp_send(5002, SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 9), 9), b"nobody");
    let stats = tunnel.stats(|s| s.udp_dropped == 1).await;
    assert_eq!(stats.udp_flows, 2, "{stats:?}");

    // While the flows are open the index has nothing of them; they say what they carried
    // when they end — after thirty silent seconds, or, as here, when the proxy stops.
    assert!(tunnel.lines("udp").is_empty());
    let dir = tunnel.proxy.session_dir();
    let mut tunnel = tunnel;
    tunnel.proxy.running.take().unwrap().stop().await;
    let index = std::fs::read_to_string(dir.join("index.jsonl")).unwrap();
    let mut lines: Vec<serde_json::Value> = index.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|l| l["kind"] == "udp").collect();
    lines.sort_by_key(|l| l["packets_out"].as_u64());
    assert_eq!(lines.len(), 2, "{lines:?}");
    let numbers = |l: &serde_json::Value| (l["packets_out"].as_u64().unwrap(), l["packets_in"].as_u64().unwrap(), l["bytes_out"].as_u64().unwrap(), l["bytes_in"].as_u64().unwrap());
    assert_eq!((numbers(&lines[0]), numbers(&lines[1])), ((1, 1, 5, 5), (4, 4, 15, 3011)));
    for line in &lines {
        assert_eq!(line.as_object().unwrap().keys().collect::<Vec<_>>(), ["kind", "t", "peer", "dst", "packets_out", "packets_in", "bytes_out", "bytes_in"]);
        assert_eq!((line["peer"].as_str(), line["dst"].as_str()), (Some("iPhone"), Some(site_addr.to_string().as_str())));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_answers_a_ping_and_refuses_the_rest_of_its_network() {
    let tunnel = Tunnel::start(|_| {}).await;
    let phone = tunnel.phone().await;
    // An echo request to the server's address comes back as its reply.
    let echo = |to: Ipv4Addr| {
        let icmp = smoltcp::wire::Icmpv4Repr::EchoRequest { ident: 1, seq_no: 2, data: b"ping" };
        let ip = smoltcp::wire::Ipv4Repr { src_addr: phone.address, dst_addr: to, next_header: smoltcp::wire::IpProtocol::Icmp, payload_len: icmp.buffer_len(), hop_limit: 64 };
        let mut bytes = vec![0u8; ip.buffer_len() + icmp.buffer_len()];
        ip.emit(&mut smoltcp::wire::Ipv4Packet::new_unchecked(&mut bytes[..]), &Default::default());
        icmp.emit(&mut smoltcp::wire::Icmpv4Packet::new_unchecked(&mut bytes[ip.buffer_len()..]), &Default::default());
        bytes
    };
    phone.send_ip(echo(Ipv4Addr::new(10, 77, 0, 1)));
    let reply = phone.recv_other(LONG).await.expect("the server did not answer a ping");
    let ip = smoltcp::wire::Ipv4Packet::new_checked(&reply[..]).unwrap();
    assert_eq!((ip.src_addr(), ip.dst_addr()), (Ipv4Addr::new(10, 77, 0, 1), phone.address));
    let icmp = smoltcp::wire::Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert_eq!(smoltcp::wire::Icmpv4Repr::parse(&icmp, &Default::default()), Ok(smoltcp::wire::Icmpv4Repr::EchoReply { ident: 1, seq_no: 2, data: b"ping" }));
    // A ping to anywhere else is nobody's to answer.
    phone.send_ip(echo(SITE));
    assert_eq!(phone.recv_other(SHORT).await, None);
    let stats = tunnel.stats(|s| s.dropped == 1).await;
    assert_eq!(stats.icmp_answered, 1);

    // TCP to the tunnel's own network — the server's address or another peer's — is
    // refused at once: it is not a way to this machine's real network, where such an
    // address may be somebody's.
    // (But for what the server itself serves there: DNS on port 53 and its page on port
    // 80, see below.)
    for to in ["10.77.0.1:8080", "10.77.0.3:22", "10.77.0.3:80", "10.77.0.3:53"] {
        let refused = phone.connect_within(to.parse().unwrap(), LONG).await;
        assert_eq!(refused.err().map(|e| e.kind()), Some(std::io::ErrorKind::ConnectionRefused), "{to}");
    }
    let stats = tunnel.stack().stats();
    assert_eq!((stats.tcp_refused, stats.tcp_accepted, tunnel.stack().connections()), (4, 0, 0), "{stats:?}");
    assert!(tunnel.proxy.entries(0).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_connection_record_says_which_peer() {
    let origin = common::origin_tls(&["http/1.1"]);
    let mut control = std::path::PathBuf::new();
    let tunnel = Tunnel::start(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        control = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = geist_core::Control::At(control.clone());
    })
    .await;
    let phone = tunnel.phone().await;
    let tls = common::tls_connect(phone.connect(origin.addr).await, &tunnel.proxy.ca_pem(), "localhost", &["http/1.1"]).await.unwrap();
    assert_eq!(http_get(tls, "localhost", "/who").await.status, 200);
    tunnel.proxy.entries(1).await;

    // The record: the phone's tunnel address as the client, the peer by name, no process.
    let dir = tunnel.proxy.session_dir();
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("raw/conn/000001.json")).unwrap()).unwrap();
    assert_eq!(record["via"], serde_json::json!({"kind": "wireguard", "peer": "iPhone"}), "{record}");
    assert!(record["client"].as_str().unwrap().starts_with("10.77.0.2:"), "{record}");
    assert_eq!(record["process"], serde_json::Value::Null);
    assert_eq!((record["target"].as_str(), record["intercepted"].as_bool()), (Some(origin.addr.to_string().as_str()), Some(true)));
    // The `conn` line of the index says the same.
    let mut lines = Vec::new();
    for _ in 0..100 {
        lines = tunnel.lines("conn");
        if !lines.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["via"], serde_json::json!({"kind": "wireguard", "peer": "iPhone"}), "{}", lines[0]);
    assert_eq!((lines[0]["client"].as_str(), lines[0]["process"].is_null(), lines[0]["host"].as_str()), (record["client"].as_str(), true, Some("localhost")));
    // And the text, for people.
    let text = std::fs::read_to_string(dir.join("tls/000001.txt")).unwrap();
    assert!(text.lines().next().unwrap().contains("via wireguard (iPhone)"), "{text}");
    // The exchange names its connection as every exchange does.
    let entries = tunnel.proxy.entries(1).await;
    assert_eq!(entries[0].json["conn"], 1);

    // A client of the proxy's own port is recorded as before: how it came is a word, and
    // its `conn` line says nothing of it.
    let client = common::proxied_client(&format!("http://{}", tunnel.proxy.addr), &tunnel.proxy.ca_pem(), false);
    assert_eq!(client.get(format!("https://localhost:{}/direct", origin.addr.port())).send().await.unwrap().status().as_u16(), 200);
    tunnel.proxy.entries(2).await;
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("raw/conn/000002.json")).unwrap()).unwrap();
    assert_eq!(record["via"], "connect");

    // `status` lists the peer with what it carried, and no key of anybody's.
    let asked = control.clone();
    let status = tokio::task::spawn_blocking(move || geist_core::control::request(&asked, "status")).await.unwrap().unwrap();
    let wireguard = &status["wireguard"];
    assert_eq!(wireguard["addr"], tunnel.addr.to_string().as_str(), "{status}");
    let peer = &wireguard["peers"][0];
    assert_eq!(peer.as_object().unwrap().keys().collect::<Vec<_>>(), ["name", "address", "last_handshake", "rx", "tx"]);
    assert_eq!((peer["name"].as_str(), peer["address"].as_str()), (Some("iPhone"), Some("10.77.0.2")));
    assert!(peer["rx"].as_u64().unwrap() > 0 && peer["tx"].as_u64().unwrap() > 0, "{peer}");
    assert!(time::OffsetDateTime::parse(peer["last_handshake"].as_str().unwrap(), &time::format_description::well_known::Rfc3339).is_ok(), "{peer}");
    let state = std::fs::read_to_string(tunnel.peers.path()).unwrap();
    let state: serde_json::Value = serde_json::from_str(&state).unwrap();
    let said = status.to_string();
    for key in [&state["server"]["private_key"], &state["server"]["public_key"], &state["peers"][0]["private_key"], &state["peers"][0]["public_key"]] {
        assert!(!said.contains(key.as_str().unwrap()), "a key in {said}");
    }
    // A peer that never joined is listed without a handshake; a proxy without WireGuard
    // says null.
    tunnel.peers.add("iPad").unwrap();
    let asked = control.clone();
    let status = tokio::task::spawn_blocking(move || geist_core::control::request(&asked, "status")).await.unwrap().unwrap();
    assert_eq!(status["wireguard"]["peers"][1], serde_json::json!({"name": "iPad", "address": "10.77.0.3", "last_handshake": null, "rx": 0, "tx": 0}));
    let mut plain_control = std::path::PathBuf::new();
    let plain = common::start_proxy(|cfg| {
        plain_control = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = geist_core::Control::At(plain_control.clone());
    })
    .await;
    assert!(plain.running().wireguard().is_none());
    let status = tokio::task::spawn_blocking(move || geist_core::control::request(&plain_control, "status")).await.unwrap().unwrap();
    assert_eq!(status["wireguard"], serde_json::Value::Null, "{status}");
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_ends_tunnel_connections_like_any_other() {
    // A response that begins and does not end, and a tunnel that is open.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf".to_vec();
    let gated = common::origin_gated(head, b"/later".to_vec());
    let (site, _got) = raw_site(b"\0hello".to_vec(), 1_000_000).await;
    let mut tunnel = Tunnel::start(|_| {}).await;
    let phone = tunnel.phone().await;

    let mut exchange = phone.connect(gated.addr).await;
    exchange.write_all(b"GET /slow HTTP/1.1\r\nHost: slow.test\r\n\r\n").await.unwrap();
    let mut begun = Vec::new();
    while !begun.ends_with(b"\r\n\r\nhalf") {
        let byte = tokio::time::timeout(LONG, exchange.read_u8()).await.expect("the response did not begin").unwrap();
        begun.push(byte);
    }
    let mut open = phone.connect(site).await;
    open.write_all(b"\0hi").await.unwrap();
    let mut hello = [0u8; 6];
    tokio::time::timeout(LONG, open.read_exact(&mut hello)).await.expect("the tunnel did not open").unwrap();

    let dir = tunnel.proxy.session_dir();
    let began = std::time::Instant::now();
    tokio::time::timeout(LONG, tunnel.proxy.running.take().unwrap().stop()).await.expect("the stop waited for a peer's connections");
    assert!(began.elapsed() < Duration::from_secs(3), "the stop took {:?}", began.elapsed());

    // The device learns of it at once: both connections are reset, not left to time out —
    // and by the reset alone. A FIN before it would tell an app that the response and the
    // tunnel had ended as they should, and one that read it first would never see the reset.
    for (name, stream) in [("exchange", &mut exchange), ("tunnel", &mut open)] {
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest)).await.unwrap_or_else(|_| panic!("the {name}'s connection was left open"));
        assert!(!stream.fin_arrived(), "{name}: the device was told of an orderly end before the reset");
        assert_eq!(ended.err().map(|e| e.kind()), Some(std::io::ErrorKind::ConnectionReset), "{name}: read {rest:?}");
    }
    // What was in flight is recorded as what it was: an exchange that did not end, and a
    // tunnel with what had passed.
    let entries = geist_core::session::Session::open(&dir).unwrap().entries().unwrap();
    assert_eq!(entries.len(), 2, "{entries:#?}");
    let exchange = entries.iter().find(|e| e.kind == "http").expect("no exchange in the index");
    assert!(exchange.json["incomplete"] == true || exchange.json["unfinished"] == true, "{}", exchange.line);
    let passed = entries.iter().find(|e| e.kind == "tunnel").expect("no tunnel in the index");
    assert_eq!((passed.json["up_bytes"].as_u64(), passed.json["down_bytes"].as_u64()), (Some(3), Some(6)), "{}", passed.line);
    // Nothing answers on the port any more.
    let late = Link::new(&Profile::parse(&tunnel.peers.profile("iPhone", &tunnel.addr.to_string()).unwrap())).await;
    late.raw_send(&[1, 0, 0, 0]).await;
    assert!(TcpStream::connect(tunnel.proxy.addr).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tcp_stream_survives_roaming_rekeying_and_ends_when_its_peer_is_removed() {
    const LEN: usize = 256 * 1024;
    let (up, down) = (payload(LEN, 5), payload(LEN, 6));
    let (site, mut got) = raw_site(down.clone(), LEN).await;
    let tunnel = Tunnel::start(|_| {}).await;
    let phone = tunnel.phone().await;
    let stream = phone.connect(site).await;

    // In the middle of the transfer the phone has another address, and then new keys.
    let (mut r, mut w) = tokio::io::split(stream);
    let sending = tokio::spawn(async move {
        for piece in up.chunks(LEN / 8) {
            w.write_all(piece).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        (w, up)
    });
    let mut arrived = vec![0u8; LEN];
    r.read_exact(&mut arrived[..LEN / 4]).await.unwrap();
    phone.rebind();
    tokio::time::sleep(Duration::from_millis(60)).await;
    phone.rekey();
    tokio::time::timeout(LONG * 4, r.read_exact(&mut arrived[LEN / 4..])).await.expect("the download did not go on after roaming").unwrap();
    let (w, up) = tokio::time::timeout(LONG * 4, sending).await.expect("the upload did not go on after roaming").unwrap();
    assert!(arrived == down);
    assert!(tokio::time::timeout(LONG * 4, got.recv()).await.unwrap().unwrap() == up);
    assert_eq!(tunnel.stack().stats().tcp_accepted, 1, "the connection was not the same one throughout");
    let peer = &tunnel.stack().monitor().stats()[0];
    assert_eq!(peer.handshakes, 2, "{peer:?}");

    // The peer is removed: within a moment its connection is gone from the proxy.
    let mut stream = r.unsplit(w);
    assert!(tunnel.peers.remove("iPhone").unwrap());
    for _ in 0..200 {
        if tunnel.stack().connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(tunnel.stack().connections(), 0, "a removed peer's connection is still there");
    // (The phone is told nothing: what it sends from now on is dropped unanswered.)
    stream.write_all(b"anybody?").await.unwrap();
    assert!(tokio::time::timeout(SHORT, stream.read(&mut [0u8; 1])).await.is_err());
    tunnel.proxy.entries(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_only_listens_is_still_found_when_the_peers_change() {
    // A response that begins, pauses, and goes on: while it pauses the phone has nothing
    // to send, not even an ACK.
    let gated = common::origin_gated(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf".to_vec(), b"/later".to_vec());
    let tunnel = Tunnel::start(|_| {}).await;
    let phone = tunnel.phone().await;
    let mut stream = phone.connect(gated.addr).await;
    stream.write_all(b"GET /slow HTTP/1.1\r\nHost: slow.test\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut begun = Vec::new();
    while !begun.ends_with(b"\r\n\r\nhalf") {
        let byte = tokio::time::timeout(LONG, stream.read_u8()).await.expect("the response did not begin").unwrap();
        begun.push(byte);
    }

    // Meanwhile another device is added and one is removed, and time passes.
    tunnel.peers.add("iPad").unwrap();
    tunnel.peers.add("Pixel").unwrap();
    assert!(tunnel.peers.remove("iPad").unwrap());
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // What the site sends now must find the phone, which has said nothing since.
    gated.release();
    let mut rest = Vec::new();
    tokio::time::timeout(LONG, stream.read_to_end(&mut rest)).await.expect("the rest of the response did not find the phone").unwrap();
    assert_eq!(rest, b"/later");
    assert_eq!(tunnel.proxy.entries(1).await[0].json["status"], 200);
}

// ---------------------------------------------------------------------------------------
// Task 3: DNS, names, and the server's own page.

use std::sync::atomic::AtomicUsize;
use geist_core::wg::dns::Lookup;

const SERVER: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const DNS: SocketAddrV4 = SocketAddrV4::new(SERVER, 53);
const A: u16 = 1;
const AAAA: u16 = 28;

/// A DNS query as a device sends it: one question, recursion desired, class `class`.
fn dns_query_of(id: u16, name: &str, qtype: u16, class: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out
}

fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    dns_query_of(id, name, qtype, 1)
}

/// A DNS answer, as far as these tests look at one.
#[derive(Debug)]
struct DnsAnswer {
    id: u16,
    flags: u16,
    rcode: u8,
    truncated: bool,
    /// The question section, as it came back.
    question: Vec<u8>,
    addresses: Vec<Ipv4Addr>,
    ttls: Vec<u32>,
}

/// Reads an answer to `query`: the header, the question said back, and A records that
/// name the question by pointer.
fn dns_answer(bytes: &[u8], query: &[u8]) -> DnsAnswer {
    let n = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let (id, flags, questions, answers) = (n(0), n(2), n(4), n(6));
    assert_eq!((questions, n(8), n(10)), (1, 0, 0), "not one question and only answers: {bytes:?}");
    let question = &query[12..];
    assert_eq!(&bytes[12..12 + question.len()], question, "the question did not come back as it was asked");
    let mut at = 12 + question.len();
    let (mut addresses, mut ttls) = (Vec::new(), Vec::new());
    for _ in 0..answers {
        assert_eq!(bytes[at..at + 6], [0xc0, 12, 0, 1, 0, 1], "not an A record of the name that was asked for");
        ttls.push(u32::from_be_bytes(bytes[at + 6..at + 10].try_into().unwrap()));
        assert_eq!(n(at + 10), 4);
        addresses.push(Ipv4Addr::new(bytes[at + 12], bytes[at + 13], bytes[at + 14], bytes[at + 15]));
        at += 16;
    }
    assert_eq!(at, bytes.len(), "something follows the answers");
    // An answer, with recursion available.
    assert_eq!(flags & 0x8080, 0x8080, "{flags:#06x}");
    DnsAnswer { id, flags, rcode: (flags & 0xf) as u8, truncated: flags & 0x0200 != 0, question: question.to_vec(), addresses, ttls }
}

impl Tunnel {
    /// Puts `resolver` in the system resolver's place and counts how often it is asked.
    fn resolver(&self, resolver: impl Fn(&str) -> Lookup + Send + Sync + 'static) -> Arc<AtomicUsize> {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        self.stack().set_resolver(Arc::new(move |name: &str| {
            counted.fetch_add(1, Ordering::SeqCst);
            resolver(name)
        }));
        asked
    }
}

/// Asks the server over UDP, from the phone's `port`, and reads the answer.
async fn ask_raw(phone: &Phone, port: u16, query: &[u8]) -> DnsAnswer {
    phone.udp_send(port, DNS, query);
    let packet = phone.recv_other(LONG).await.expect("no answer from the server's DNS");
    let (from, from_port, to, to_port, payload) = udp_of(&packet);
    assert_eq!((from, from_port, to, to_port), (SERVER, 53, phone.address, port), "the answer did not come from where the question went");
    dns_answer(&payload, query)
}

async fn ask(phone: &Phone, port: u16, name: &str, qtype: u16) -> DnsAnswer {
    let answer = ask_raw(phone, port, &dns_query(port, name, qtype)).await;
    assert_eq!(answer.id, port);
    answer
}

/// The `conn` lines of the index, once there are `n`.
async fn conn_lines(tunnel: &Tunnel, n: usize) -> Vec<serde_json::Value> {
    for _ in 0..250 {
        let lines = tunnel.lines("conn");
        if lines.len() >= n {
            return lines;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the index never had {n} conn lines: {:?}", tunnel.lines("conn"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_by_address_is_labelled_with_the_name_the_device_asked_for() {
    let origin = common::origin_tls(&["http/1.1"]);
    let plain = common::origin_raw_h1();
    let tunnel = Tunnel::start(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    // The resolver of this test knows one name, and it is at the test's sites.
    let asked = tunnel.resolver(|name| if name == "localhost" { Lookup::Found(vec![Ipv4Addr::LOCALHOST]) } else { Lookup::NoSuchName });
    let phone = tunnel.phone().await;

    // The device asks for the name, as it does before every connection…
    let answer = ask(&phone, 5300, "localhost", A).await;
    assert_eq!((answer.rcode, &answer.addresses[..], &answer.ttls[..]), (0, &[Ipv4Addr::LOCALHOST][..], &[30][..]), "{answer:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // …and connects to the address it was told, saying no name in its ClientHello. The
    // certificate it is shown is for the name it asked for: it checks it against that.
    let stream = phone.connect(origin.addr).await;
    let tls = common::tls_connect_without_sni(stream, &tunnel.proxy.ca_pem(), "localhost", &["http/1.1"]).await.expect("no certificate for the name the device asked for");
    let res = http_get(tls, "localhost", "/named").await;
    assert_eq!(res.status, 200);

    // The exchange is the name's, sent to the address the device chose.
    let entries = tunnel.proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["url"], format!("https://localhost:{}/named", origin.addr.port()).as_str(), "{line}");
    assert_eq!(line["host"], "localhost");
    assert_eq!(origin.seen()[0].target, "/named");
    // And so is the connection: the hello named nobody, the record does.
    let conns = conn_lines(&tunnel, 1).await;
    assert_eq!(conns[0]["host"], "localhost", "{}", conns[0]);
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(tunnel.proxy.session_dir().join("raw/conn/000001.json")).unwrap()).unwrap();
    assert_eq!((record["client_hello"]["sni"].is_null(), record["target"].as_str()), (true, Some(origin.addr.to_string().as_str())), "{record}");
    assert_eq!(record["via"], serde_json::json!({"kind": "wireguard", "peer": "iPhone"}));

    // Plain HTTP to the address: the exchange names what was asked for, too.
    let res = http_get(phone.connect(plain.addr).await, "localhost", "/plain").await;
    assert_eq!(res.status, 200);
    let entries = tunnel.proxy.entries(2).await;
    assert_eq!(entries[1].json["url"], format!("http://localhost:{}/plain", plain.addr.port()).as_str(), "{}", entries[1].line);
    assert_eq!(plain.seen()[0].target, "/plain");

    // Another device, that asked for nothing, is another matter: for it the address is
    // all there is. (A client that connects to an address checks the certificate
    // against the address.)
    tunnel.peers.add("iPad").unwrap();
    let tablet = tunnel.phone_via("iPad", tunnel.addr, DEFAULT_MTU).await;
    let tls = common::tls_connect(tablet.connect(origin.addr).await, &tunnel.proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.expect("no certificate for the address");
    assert_eq!(http_get(tls, "localhost", "/unnamed").await.status, 200);
    let entries = tunnel.proxy.entries(3).await;
    assert_eq!(entries[2].json["url"], format!("https://{}/unnamed", origin.addr).as_str(), "{}", entries[2].line);
    // The device that did ask can also be one that checks against the address.
    let tls = common::tls_connect(phone.connect(origin.addr).await, &tunnel.proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.expect("the certificate for a remembered name does not hold the address as well");
    assert_eq!(http_get(tls, "localhost", "/both").await.status, 200);
    assert_eq!(tunnel.proxy.entries(4).await[3].json["url"], format!("https://localhost:{}/both", origin.addr.port()).as_str());
    // The names are a peer's own, and go with it.
    let stack = tunnel.stack();
    let (phone_id, tablet_id) = (tunnel.peers.list()[0].id(), tunnel.peers.list()[1].id());
    assert_eq!(stack.names().get(phone_id, Ipv4Addr::LOCALHOST).as_deref(), Some("localhost"));
    assert_eq!(stack.names().get(tablet_id, Ipv4Addr::LOCALHOST), None);
    assert!(tunnel.peers.remove("iPhone").unwrap());
    for _ in 0..100 {
        if stack.names().len(phone_id) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(stack.names().len(phone_id), 0, "a removed peer's names were kept");
}

#[tokio::test(flavor = "multi_thread")]
async fn sni_wins_over_the_remembered_name() {
    let origin = common::origin_tls(&["http/1.1"]);
    // What the device asked DNS for is never read; what its hello names is another site.
    let tunnel = Tunnel::start(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.passthrough = vec!["asked.test".to_string()];
    })
    .await;
    tunnel.resolver(|name| if name == "asked.test" { Lookup::Found(vec![Ipv4Addr::LOCALHOST]) } else { Lookup::NoSuchName });
    let phone = tunnel.phone().await;
    assert_eq!(ask(&phone, 5300, "asked.test", A).await.addresses, [Ipv4Addr::LOCALHOST]);

    // A hello that names a site: that name is the site, whatever was asked for before.
    // It is read (the passthrough list names the other), and the certificate is its.
    let stream = phone.connect(origin.addr).await;
    let tls = common::tls_connect(stream, &tunnel.proxy.ca_pem(), "localhost", &["http/1.1"]).await.expect("the hello's name did not decide");
    assert_eq!(http_get(tls, "localhost", "/sni").await.status, 200);
    let entries = tunnel.proxy.entries(1).await;
    assert_eq!(entries[0].json["url"], format!("https://localhost:{}/sni", origin.addr.port()).as_str(), "{}", entries[0].line);
    assert_eq!(conn_lines(&tunnel, 1).await[0]["host"], "localhost");

    // A hello that names nobody: the remembered name is the site, and that one is on the
    // passthrough list — the tunnel is not read, and the device sees the site's own
    // certificate, not the proxy's.
    let stream = phone.connect(origin.addr).await;
    let tls = common::tls_connect_without_sni(stream, &origin.root_pem, "localhost", &["http/1.1"]).await.expect("the remembered name did not decide for a hello without one");
    assert_eq!(http_get(tls, "localhost", "/passed").await.status, 200);
    let entries = tunnel.proxy.entries(2).await;
    let line = &entries[1].json;
    assert_eq!((line["kind"].as_str(), line["reason"].as_str()), (Some("tunnel"), Some("passthrough")), "{line}");
    assert_eq!(conn_lines(&tunnel, 2).await[1]["host"], "asked.test");
    assert_eq!(origin.seen().iter().map(|seen| seen.target.clone()).collect::<Vec<_>>(), ["/sni", "/passed"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn aaaa_is_answered_empty_and_other_types_notimp() {
    // An upstream proxy is set: UDP is not forwarded then (it would go around the proxy).
    // DNS is not forwarded UDP — the server answers it — and works all the same.
    let tunnel = Tunnel::start(|cfg| cfg.upstream.proxy = Some("http://127.0.0.1:9".to_string())).await;
    let asked = tunnel.resolver(|name| match name {
        "site.test" => Lookup::Found(vec![Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(203, 0, 113, 8)]),
        "v6only.test" => Lookup::Found(Vec::new()),
        "broken.test" => Lookup::Failed,
        _ => Lookup::NoSuchName,
    });
    let phone = tunnel.phone().await;

    // AAAA: no error and no record — and nobody is asked. The device stays on IPv4.
    let answer = ask(&phone, 5301, "site.test", AAAA).await;
    assert_eq!((answer.rcode, answer.addresses.len(), answer.truncated), (0, 0, false), "{answer:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    // Other types, and other classes: not implemented. (65 is HTTPS, which phones ask for.)
    for (n, qtype) in [65u16, 16, 15, 12, 255, 2, 6].into_iter().enumerate() {
        let answer = ask(&phone, 5310 + n as u16, "site.test", qtype).await;
        assert_eq!((answer.rcode, answer.addresses.len()), (4, 0), "type {qtype}: {answer:?}");
    }
    assert_eq!(ask_raw(&phone, 5320, &dns_query_of(1, "site.test", A, 3)).await.rcode, 4);
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    // A: the system's resolver is asked, and every address is in the answer, for 30 s.
    // The name comes back in the device's own spelling.
    let query = dns_query(77, "SiTe.TeSt", A);
    let answer = ask_raw(&phone, 5330, &query).await;
    assert_eq!((answer.id, answer.rcode), (77, 0));
    assert_eq!((answer.addresses, answer.ttls), (vec![Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(203, 0, 113, 8)], vec![30, 30]));
    assert_eq!(answer.question, query[12..]);
    // Recursion desired is said back as it was asked.
    assert_eq!(answer.flags & 0x0100, 0x0100);
    // A name with no IPv4 address; a name there is not; a resolver that cannot say.
    assert_eq!((ask(&phone, 5331, "v6only.test", A).await.rcode, ask(&phone, 5332, "nowhere.test", A).await.rcode, ask(&phone, 5333, "broken.test", A).await.rcode), (0, 3, 2));
    assert_eq!(asked.load(Ordering::SeqCst), 4);
    // A name no resolver is asked for (it is not a host name) is answered here.
    assert_eq!(ask(&phone, 5334, "a b.test", A).await.rcode, 3);
    assert_eq!(asked.load(Ordering::SeqCst), 4);

    let stats = tunnel.stats(|s| s.dns_answered == 14).await;
    assert_eq!((stats.dns_dropped, stats.udp_flows, stats.udp_dropped), (0, 0, 0), "{stats:?}");
    // Other UDP is dropped, as before, while the upstream proxy is set.
    phone.udp_send(5400, SocketAddrV4::new(SITE, 443), b"quic?");
    tunnel.stats(|s| s.udp_dropped == 1 && s.udp_flows == 0).await;
    // The names that were answered are remembered; nothing else is.
    let (stack, id) = (tunnel.stack(), tunnel.peers.list()[0].id());
    assert_eq!(stack.names().get(id, Ipv4Addr::new(203, 0, 113, 8)).as_deref(), Some("site.test"));
    assert_eq!(stack.names().len(id), 2);
    assert!(tunnel.lines("udp").is_empty() && tunnel.proxy.entries(0).await.is_empty(), "a DNS question left a record");
}

/// The server's own DNS answers do not wait in the queue the UDP flows' answers wait in: a
/// fast flow that keeps that queue full (a download over QUIC, say) does not make the
/// device's name lookups go unanswered.
#[tokio::test(flavor = "multi_thread")]
async fn a_fast_udp_flow_does_not_crowd_out_the_servers_dns_answers() {
    // Eight "sites", each answering its first datagram with as many as it can send for
    // three seconds: more than the stack can put into the tunnel.
    let mut sites = Vec::new();
    for _ in 0..8 {
        let site = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(addr) = site.local_addr().unwrap() else { unreachable!() };
        sites.push(addr);
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let Ok((_, from)) = site.recv_from(&mut buf).await else { return };
            let until = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < until {
                for _ in 0..64 {
                    let _ = site.send_to(&[7u8; 200], from).await;
                }
                tokio::task::yield_now().await;
            }
        });
    }
    let tunnel = Tunnel::start(|_| {}).await;
    tunnel.resolver(|name| if name == "site.test" { Lookup::Found(vec![Ipv4Addr::new(203, 0, 113, 7)]) } else { Lookup::NoSuchName });
    let phone = tunnel.phone().await;
    for (n, site) in sites.iter().enumerate() {
        phone.udp_send(6100 + n as u16, *site, b"go");
    }
    // The flood has begun: the flows' queue is full now.
    phone.recv_other(LONG).await.expect("the flood never came");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let query = dns_query(6001, "site.test", A);
    phone.udp_send(6001, DNS, &query);
    let deadline = tokio::time::Instant::now() + LONG;
    let mut flood = 0usize;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let packet = phone.recv_other(left).await.unwrap_or_else(|| panic!("the server's DNS answer was lost under the flood ({flood} flood packets came)"));
        let (from, from_port, _, to_port, payload) = udp_of(&packet);
        if (from, from_port, to_port) == (SERVER, 53, 6001) {
            assert_eq!(dns_answer(&payload, &query).rcode, 0);
            break;
        }
        flood += 1;
    }
    assert!(flood > 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_answer_is_cut_short_over_udp_and_whole_over_tcp() {
    let tunnel = Tunnel::start(|_| {}).await;
    let many: Vec<Ipv4Addr> = (0..40).map(|n| Ipv4Addr::new(198, 51, 100, n)).collect();
    let given = many.clone();
    tunnel.resolver(move |name| if name == "many.example.test" { Lookup::Found(given.clone()) } else { Lookup::NoSuchName });
    let phone = tunnel.phone().await;

    // Forty addresses do not fit the 512 bytes of a datagram: the answer says so (TC)
    // and has none of them.
    let query = dns_query(9, "many.example.test", A);
    let cut = ask_raw(&phone, 5300, &query).await;
    assert_eq!((cut.rcode, cut.truncated, cut.addresses.len()), (0, true, 0), "{cut:?}");

    // The device asks again over TCP, port 53: each message with its length in front.
    let mut stream = phone.connect(DNS.into()).await;
    let over_tcp = |query: &[u8]| [&(query.len() as u16).to_be_bytes()[..], query].concat();
    stream.write_all(&over_tcp(&query)).await.unwrap();
    let len = tokio::time::timeout(LONG, stream.read_u16()).await.expect("no answer over TCP").unwrap();
    let mut bytes = vec![0u8; usize::from(len)];
    stream.read_exact(&mut bytes).await.unwrap();
    let whole = dns_answer(&bytes, &query);
    // As whole as an answer is made: 32 addresses.
    assert_eq!((whole.rcode, whole.truncated, &whole.addresses[..]), (0, false, &many[..32]), "{whole:?}");
    // The connection takes another question, and one that is no question ends it.
    let other = dns_query(10, "nowhere.test", A);
    stream.write_all(&over_tcp(&other)).await.unwrap();
    let len = tokio::time::timeout(LONG, stream.read_u16()).await.expect("no second answer over TCP").unwrap();
    let mut bytes = vec![0u8; usize::from(len)];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(dns_answer(&bytes, &other).rcode, 3);
    stream.write_all(&over_tcp(&[0xff; 40])).await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(LONG, stream.read_to_end(&mut rest)).await.expect("the connection stayed open after rubbish").unwrap();
    assert!(rest.is_empty(), "rubbish over TCP was answered: {rest:?}");

    let stats = tunnel.stats(|s| s.dns_answered == 3 && s.dns_dropped == 1).await;
    // It was the server's own connection: nothing was handed to the proxy or recorded.
    assert_eq!(stats.tcp_refused, 0, "{stats:?}");
    assert!(tunnel.proxy.entries(0).await.is_empty() && tunnel.lines("conn").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn geist_proxy_resolves_to_the_server_and_serves_the_page() {
    let tunnel = Tunnel::start(|cfg| cfg.local_targets = LocalTargets::default()).await;
    let asked = tunnel.resolver(|_| Lookup::Failed);
    let phone = tunnel.phone().await;

    // The name is the server's own address in the tunnel; nobody else is asked for it.
    let answer = ask(&phone, 5300, "Geist.Proxy", A).await;
    assert_eq!((answer.rcode, &answer.addresses[..]), (0, &[SERVER][..]), "{answer:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    // Port 80 there is the page with the certificate steps, which says how this device
    // is connected.
    let get = |path: &'static str| async {
        let stream = phone.connect(SocketAddr::new(SERVER.into(), 80)).await;
        http_get(stream, "geist.proxy", path).await
    };
    let page = get("/").await;
    assert_eq!((page.status, page.header("content-type").as_deref()), (200, Some("text/html; charset=utf-8")), "{}", page.head);
    let html = String::from_utf8(page.body.clone()).unwrap();
    assert!(html.contains("connected through WireGuard as peer <strong>iPhone</strong>"), "{html}");
    assert!(html.contains("/geist-ca.mobileconfig") && html.contains("Certificate Trust Settings"), "the certificate steps are missing");
    // The certificate itself, and never anything else.
    let pem = get("/geist-ca.pem").await;
    assert_eq!((pem.status, String::from_utf8(pem.body.clone()).unwrap()), (200, tunnel.proxy.ca_pem()));
    assert_eq!((get("/geist-ca.cer").await.status, get("/geist-ca.mobileconfig").await.status, get("/ca.key").await.status), (200, 200, 404));
    // By the address alone it is the same page: whatever host a request names, nothing
    // that arrives here is sent anywhere.
    let stream = phone.connect(SocketAddr::new(SERVER.into(), 80)).await;
    let by_address = http_get(stream, "example.com", "http://example.com/").await;
    assert_eq!(by_address.status, 200);
    assert!(String::from_utf8(by_address.body.clone()).unwrap().contains("as peer <strong>iPhone</strong>"));

    // Each is recorded as the proxy's own answer, of this device's.
    let entries = tunnel.proxy.entries(6).await;
    for entry in &entries {
        assert!(entry.json["url"].as_str().unwrap().starts_with("http://geist.proxy/"), "{}", entry.line);
        assert!(entry.json["client"].as_str().unwrap().starts_with("10.77.0.2:"), "{}", entry.line);
    }
    assert_eq!(entries.iter().map(|e| e.json["status"].as_u64().unwrap()).collect::<Vec<_>>(), [200, 200, 200, 200, 404, 200]);
    let raw = tunnel.proxy.reader().raw(entries[0].seq).unwrap();
    assert!(raw.notes.iter().any(|note| note.contains("answered by the proxy")) && raw.remote_addr.is_none(), "{:?}", raw.notes);
    assert_eq!(asked.load(Ordering::SeqCst), 0, "a resolver was asked for the proxy's own name");
    let stats = tunnel.stack().stats();
    assert_eq!((stats.tcp_refused, stats.tcp_accepted), (0, 6), "{stats:?}");
    // What does not speak HTTP there is let go of, not passed on.
    let mut stream = phone.connect(SocketAddr::new(SERVER.into(), 80)).await;
    stream.write_all(b"\x16\x03\x01\x00\x05hello").await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(LONG * 3, stream.read_to_end(&mut rest)).await.expect("a connection that is not HTTP stayed open");
    assert_eq!(tunnel.proxy.entries(6).await.len(), 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_dns_packets_are_dropped() {
    let tunnel = Tunnel::start(|_| {}).await;
    let asked = tunnel.resolver(|_| Lookup::Found(vec![Ipv4Addr::new(192, 0, 2, 1)]));
    let phone = tunnel.phone().await;
    let good = dns_query(1, "site.test", A);
    assert_eq!(ask_raw(&phone, 5300, &good).await.addresses, [Ipv4Addr::new(192, 0, 2, 1)]);

    let mut rubbish: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xff; 5],
        common::noise(300),
        // Cut short: in the header, in the name, before the class.
        good[..7].to_vec(),
        good[..20].to_vec(),
        good[..good.len() - 1].to_vec(),
    ];
    // An answer, sent as if it were a question.
    let mut answer = good.clone();
    answer[2] |= 0x80;
    rubbish.push(answer);
    // No question; two.
    for count in [0u8, 2] {
        let mut bad = good.clone();
        bad[5] = count;
        rubbish.push(bad);
    }
    // A name that is a pointer to itself, and one that points back into itself.
    rubbish.push([&good[..12], &[0xc0, 12, 0, 1, 0, 1][..]].concat());
    rubbish.push([&good[..12], &[3, b'a', b'b', b'c', 0xc0, 12, 0, 1, 0, 1][..]].concat());
    // A label longer than a label is, and a name longer than a name is.
    rubbish.push([&good[..12], &[64u8][..], &[b'a'; 64][..], &[0, 0, 1, 0, 1][..]].concat());
    rubbish.push(dns_query(1, &[&"a".repeat(63)[..]; 5].join("."), A));
    for (n, packet) in rubbish.iter().enumerate() {
        phone.udp_send(5400 + n as u16, DNS, packet);
    }
    // None is answered, each is counted, and none became a question to the resolver or a
    // flow to anywhere.
    assert_eq!(phone.recv_other(SHORT).await.map(|packet| udp_of(&packet)), None, "rubbish was answered");
    let stats = tunnel.stats(|s| s.dns_dropped == rubbish.len() as u64).await;
    assert_eq!((stats.dns_answered, stats.udp_flows, stats.udp_dropped), (1, 0, 0), "{stats:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // The server's other UDP ports are nobody's.
    phone.udp_send(5500, SocketAddrV4::new(SERVER, 5353), &good);
    tunnel.stats(|s| s.udp_dropped == 1).await;
    // And the next real question is answered as if nothing had been.
    assert_eq!(ask(&phone, 5301, "site.test", A).await.rcode, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_is_at_this_machine_is_a_local_target_all_the_same() {
    let plain = common::origin_raw_h1();
    let origin = common::origin_tls(&["http/1.1"]);
    // The default: a peer is not taken to this machine's own services. A name of
    // somebody's choosing that resolves to them does not change what they are.
    let tunnel = Tunnel::start(|cfg| {
        cfg.local_targets = LocalTargets::default();
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
    })
    .await;
    tunnel.resolver(|name| if name == "rebound.test" { Lookup::Found(vec![Ipv4Addr::LOCALHOST]) } else { Lookup::NoSuchName });
    let phone = tunnel.phone().await;
    // The answer is given as the resolver gave it: the device may ask what it likes.
    assert_eq!(ask(&phone, 5300, "rebound.test", A).await.addresses, [Ipv4Addr::LOCALHOST]);

    let res = http_get(phone.connect(plain.addr).await, "rebound.test", "/admin").await;
    assert_eq!(res.status, 403, "{}", res.head);
    let stream = phone.connect(origin.addr).await;
    let tls = common::tls_connect_without_sni(stream, &tunnel.proxy.ca_pem(), "rebound.test", &["http/1.1"]).await.expect("the proxy did not terminate TLS");
    let res = http_get(tls, "rebound.test", "/admin").await;
    assert_eq!(res.status, 403, "{}", res.head);

    let entries = tunnel.proxy.entries(2).await;
    assert!(entries.iter().all(|e| e.line.contains("local target refused") && e.json["host"] == "rebound.test"), "{entries:#?}");
    assert_eq!((plain.connections(), origin.connections()), (0, 0), "the proxy connected to a local service for a peer");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_control_socket_changes_the_devices_of_a_running_proxy() {
    let origin = common::origin_raw_h1();
    let mut control = std::path::PathBuf::new();
    let tunnel = Tunnel::start(|cfg| {
        control = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = geist_core::Control::At(control.clone());
        cfg.wireguard.as_mut().unwrap().host = Some("192.0.2.10".to_string());
    })
    .await;
    let ask = |command: serde_json::Value| {
        let control = control.clone();
        async move { tokio::task::spawn_blocking(move || geist_core::control::request_json(&control, &command)).await.unwrap().unwrap() }
    };
    let wireguard = |op: &str, name: &str| ask(serde_json::json!({"cmd": "wireguard", "op": op, "name": name}));
    let port = tunnel.addr.port();

    // The devices, where they are kept, and what their profiles name: the host the proxy
    // was given and the port it is bound to.
    let listed = ask(serde_json::json!({"cmd": "wireguard", "op": "peers"})).await;
    assert_eq!(listed.as_object().unwrap().keys().collect::<Vec<_>>(), ["ok", "state", "addr", "endpoint", "endpoint_chosen", "peers"]);
    assert_eq!((listed["ok"].as_bool(), listed["state"].as_str(), listed["addr"].as_str()), (Some(true), tunnel.peers.path().to_str(), Some(tunnel.addr.to_string().as_str())));
    assert_eq!((listed["endpoint"].as_str(), listed["endpoint_chosen"].as_str()), (Some(format!("192.0.2.10:{port}").as_str()), Some("as given")));
    let created = tunnel.peers.list()[0].created.clone();
    assert_eq!(listed["peers"], serde_json::json!([{"name": "iPhone", "address": "10.77.0.2", "created": created, "last_handshake": null, "rx": 0, "tx": 0}]));

    // A device is added: the answer says which, and holds no key.
    let added = wireguard("add", "Pixel").await;
    assert_eq!(added["ok"], true, "{added}");
    assert_eq!(added["peer"].as_object().unwrap().keys().collect::<Vec<_>>(), ["name", "address", "created"]);
    assert_eq!((added["peer"]["name"].as_str(), added["peer"]["address"].as_str()), (Some("Pixel"), Some("10.77.0.3")));
    let state: serde_json::Value = serde_json::from_slice(&std::fs::read(tunnel.peers.path()).unwrap()).unwrap();
    let keys: Vec<String> = [&state["server"]["private_key"], &state["server"]["public_key"], &state["peers"][1]["private_key"], &state["peers"][1]["public_key"]].iter().map(|key| key.as_str().unwrap().to_string()).collect();
    assert_eq!(state["peers"][1]["name"], "Pixel", "the device is not in the state file");
    let keyless = |reply: &serde_json::Value| keys.iter().all(|key| !reply.to_string().contains(key.as_str()));
    assert!(keyless(&added), "a key in {added}");

    // Its profile, asked for by name, is the one answer with its key in it. It names the
    // proxy's endpoint, or the one that is asked for.
    let profile = wireguard("profile", "Pixel").await;
    let text = profile["profile"].as_str().unwrap();
    assert_eq!(profile["endpoint"], format!("192.0.2.10:{port}").as_str());
    assert!(text.contains(&format!("Endpoint = 192.0.2.10:{port}\n")) && text.contains(&format!("PrivateKey = {}\n", keys[2])), "{text}");
    let here = ask(serde_json::json!({"cmd": "wireguard", "op": "profile", "name": "Pixel", "endpoint": tunnel.addr.to_string()})).await;
    assert_eq!(here["profile"].as_str().unwrap(), text.replace(&format!("192.0.2.10:{port}"), &tunnel.addr.to_string()));

    // The running proxy answers the device from the moment it was added: with nothing
    // but that text, it joins and its traffic is the proxy's.
    let phone = Phone::join(&Profile::parse(here["profile"].as_str().unwrap()), DEFAULT_MTU).await;
    let res = http_get(phone.connect(origin.addr).await, "site.test", "/joined").await;
    assert_eq!(res.status, 200);
    assert!(tunnel.proxy.entries(1).await[0].json["client"].as_str().unwrap().starts_with("10.77.0.3:"));
    let listed = ask(serde_json::json!({"cmd": "wireguard", "op": "peers"})).await;
    let pixel = &listed["peers"][1];
    assert!(pixel["last_handshake"].is_string() && pixel["rx"].as_u64().unwrap() > 0 && pixel["tx"].as_u64().unwrap() > 0, "{pixel}");
    // Neither the list nor `status` has a key, whoever joined.
    let status = ask(serde_json::json!({"cmd": "status"})).await;
    assert!(keyless(&listed) && keyless(&status), "a key in {listed} or {status}");
    assert_eq!(status["wireguard"]["peers"][1]["name"], "Pixel");

    // What cannot be done is said, and changes nothing.
    for (command, why) in [
        (serde_json::json!({"cmd": "wireguard", "op": "add", "name": "Pixel"}), "already"),
        (serde_json::json!({"cmd": "wireguard", "op": "add", "name": "a/b"}), "letters, digits"),
        (serde_json::json!({"cmd": "wireguard", "op": "add"}), "\"name\""),
        (serde_json::json!({"cmd": "wireguard", "op": "profile", "name": "nobody"}), "no device named"),
        (serde_json::json!({"cmd": "wireguard", "op": "profile", "name": "Pixel", "endpoint": "host\nAllowedIPs = 10.0.0.0/8"}), "not a host name"),
        (serde_json::json!({"cmd": "wireguard", "op": "profile", "name": "Pixel", "endpoint": 7}), "HOST:PORT"),
        (serde_json::json!({"cmd": "wireguard", "op": "remove", "name": "nobody"}), "no device named"),
        (serde_json::json!({"cmd": "wireguard", "op": "keys"}), "\"op\" must be"),
        (serde_json::json!({"cmd": "wireguard"}), "\"op\" must be"),
    ] {
        let reply = ask(command.clone()).await;
        assert_eq!(reply["ok"], false, "{command}: {reply}");
        let error = reply["error"].as_str().unwrap();
        assert!(error.starts_with("wireguard: ") && error.contains(why) && keyless(&reply), "{command}: {error}");
    }
    assert_eq!(tunnel.peers.list().iter().map(|peer| peer.name.clone()).collect::<Vec<_>>(), ["iPhone", "Pixel"]);

    // Removed: cut off at once, as when the state is changed in the process itself.
    let held = phone.connect(origin.addr).await;
    tunnel.stats(|s| s.tcp_accepted == 2).await;
    assert_eq!(wireguard("remove", "Pixel").await, serde_json::json!({"ok": true, "state": tunnel.peers.path().to_str().unwrap()}));
    for _ in 0..200 {
        if tunnel.stack().connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(tunnel.stack().connections(), 0, "a removed device's connection is still there");
    assert_eq!(phone.connect_within(origin.addr, Duration::from_millis(800)).await.err().map(|e| e.kind()), Some(std::io::ErrorKind::TimedOut));
    assert_eq!(ask(serde_json::json!({"cmd": "wireguard", "op": "peers"})).await["peers"].as_array().unwrap().len(), 1);
    drop(held);

    // A proxy without WireGuard says that it has none.
    let mut plain_control = std::path::PathBuf::new();
    let _plain = common::start_proxy(|cfg| {
        plain_control = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = geist_core::Control::At(plain_control.clone());
    })
    .await;
    let reply = tokio::task::spawn_blocking(move || geist_core::control::request_json(&plain_control, &serde_json::json!({"cmd": "wireguard", "op": "peers"}))).await.unwrap().unwrap();
    assert_eq!((reply["ok"].as_bool(), reply["error"].as_str().unwrap().contains("without WireGuard")), (Some(false), true), "{reply}");
}

// ---------------------------------------------------------------------------------------
// Switched on and off on a proxy that runs (the window's Devices panel).

/// A proxy that was started without WireGuard has it switched on through its control
/// socket, a device joins and is served, and switched off again: the device's connection
/// is reset at once, the port is let go of, and the devices are still there the next time.
/// Everything binds loopback.
#[tokio::test(flavor = "multi_thread")]
async fn wireguard_is_switched_on_and_off_on_a_running_proxy() {
    let (site, _got) = raw_site(b"\0hello".to_vec(), 1_000_000).await;
    let mut control = std::path::PathBuf::new();
    let mut proxy = common::start_proxy(|cfg| {
        control = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = geist_core::Control::At(control.clone());
        cfg.local_targets = LocalTargets::Always;
    })
    .await;
    let ask = |command: serde_json::Value| {
        let control = control.clone();
        async move { tokio::task::spawn_blocking(move || geist_core::control::request_json(&control, &command)).await.unwrap().unwrap() }
    };
    let wireguard = |op: &str, more: serde_json::Value| {
        let mut command = serde_json::json!({"cmd": "wireguard", "op": op});
        if let (Some(command), Some(more)) = (command.as_object_mut(), more.as_object()) {
            command.extend(more.clone());
        }
        ask(command)
    };
    let refused = |reply: &serde_json::Value, why: &str| {
        assert_eq!(reply["ok"], false, "{reply}");
        let error = reply["error"].as_str().unwrap();
        assert!(error.starts_with("wireguard: ") && error.contains(why), "{error}");
    };
    assert_eq!(ask(serde_json::json!({"cmd": "status"})).await["wireguard"], serde_json::Value::Null);

    // What cannot be listened on, or put in a profile, switches nothing on.
    refused(&wireguard("on", serde_json::json!({"listen": "nowhere"})).await, "\"listen\"");
    refused(&wireguard("on", serde_json::json!({"listen": "127.0.0.1:0", "host": "a b"})).await, "not a host name");
    refused(&wireguard("off", serde_json::json!({})).await, "off already");
    assert!(proxy.running().wireguard().is_none());

    // On: on loopback, with the host profiles are to name.
    let on = wireguard("on", serde_json::json!({"listen": "127.0.0.1:0", "host": "vpn.example.test"})).await;
    assert_eq!(on["ok"], true, "{on}");
    let addr: SocketAddr = on["addr"].as_str().unwrap().parse().unwrap();
    assert!(addr.ip().is_loopback() && addr.port() != 0, "{on}");
    assert_eq!(on["endpoint"], format!("vpn.example.test:{}", addr.port()).as_str(), "{on}");
    // Loopback is open to nobody else: there is nothing to warn of.
    assert_eq!(on["warning"], serde_json::Value::Null, "{on}");
    assert_eq!(ask(serde_json::json!({"cmd": "status"})).await["wireguard"]["addr"], addr.to_string().as_str());
    assert_eq!(proxy.running().wireguard().map(|stack| stack.monitor().addr()), Some(addr));
    refused(&wireguard("on", serde_json::json!({"listen": "127.0.0.1:0"})).await, "on already");
    // Its state is the configuration directory's, as `run --wireguard` has it.
    let state = proxy.tmp.path().join("ca").join("wireguard.json");
    assert_eq!(wireguard("peers", serde_json::json!({})).await["state"], state.to_str().unwrap());

    // A device joins and is served.
    assert_eq!(wireguard("add", serde_json::json!({"name": "iPhone"})).await["ok"], true);
    let profile = wireguard("profile", serde_json::json!({"name": "iPhone", "endpoint": addr.to_string()})).await;
    let phone = Phone::join(&Profile::parse(profile["profile"].as_str().unwrap()), DEFAULT_MTU).await;
    let mut open = phone.connect(site).await;
    open.write_all(b"\0hi").await.unwrap();
    let mut hello = [0u8; 6];
    tokio::time::timeout(LONG, open.read_exact(&mut hello)).await.expect("the device was not served").unwrap();

    // Off: the device learns at once, the port is free, the proxy goes on.
    let began = std::time::Instant::now();
    assert_eq!(wireguard("off", serde_json::json!({})).await, serde_json::json!({"ok": true}));
    assert!(began.elapsed() < Duration::from_secs(3), "switching off took {:?}", began.elapsed());
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(2), open.read_to_end(&mut rest)).await.expect("the device's connection was left open");
    assert_eq!(ended.err().map(|e| e.kind()), Some(std::io::ErrorKind::ConnectionReset), "read {rest:?}");
    assert!(proxy.running().wireguard().is_none());
    assert_eq!(ask(serde_json::json!({"cmd": "status"})).await["wireguard"], serde_json::Value::Null);
    refused(&wireguard("peers", serde_json::json!({})).await, "without WireGuard");
    drop(UdpSocket::bind(addr).await.expect("the port is still taken after switching off"));

    // On again, on the same port: the devices are the ones of before.
    let again = wireguard("on", serde_json::json!({"listen": addr.to_string()})).await;
    assert_eq!((again["ok"].as_bool(), again["addr"].as_str()), (Some(true), Some(addr.to_string().as_str())), "{again}");
    let listed = wireguard("peers", serde_json::json!({})).await;
    assert_eq!(listed["peers"].as_array().unwrap().iter().map(|peer| peer["name"].as_str().unwrap()).collect::<Vec<_>>(), ["iPhone"]);
    // And a stop ends it as it ends one the proxy started with.
    tokio::time::timeout(LONG, proxy.running.take().unwrap().stop()).await.expect("the stop waited");
    drop(UdpSocket::bind(addr).await.expect("the port is still taken after the proxy stopped"));
}

/// The `dns` rules (stage 7): a device that asks the proxy's DNS for a spoofed name is told
/// what the rule says — the address, or the addresses of the name it leads to — and the
/// system's resolver is not asked for the spoofed name. What the device then connects to is
/// held to the local-target rule like any address.
#[tokio::test(flavor = "multi_thread")]
async fn the_dns_answers_a_spoofed_name_with_what_the_rule_says() {
    let plain = common::origin_raw_h1();
    let tunnel = Tunnel::start(|_| {}).await;
    let rules = geist_core::rules::Rules::from_json(&serde_json::json!({"version": 1, "dns": [
        {"host": "*.spoofed.test", "to": "127.0.0.1"},
        {"host": "alias.test", "to": "localhost"},
        {"host": "v6.test", "to": "::1"},
        {"on": false, "host": "off.test", "to": "127.0.0.1"}]}))
    .unwrap();
    tunnel.proxy.running().set_rules(rules).unwrap();
    let asked_for = Arc::new(std::sync::Mutex::new(Vec::new()));
    let names = asked_for.clone();
    tunnel.stack().set_resolver(Arc::new(move |name: &str| {
        names.lock().unwrap().push(name.to_string());
        if name == "localhost" { Lookup::Found(vec![Ipv4Addr::LOCALHOST]) } else { Lookup::NoSuchName }
    }));
    let phone = tunnel.phone().await;

    // The address of the rule, without the system's resolver being asked.
    let answer = ask(&phone, 5301, "www.spoofed.test", A).await;
    assert_eq!((answer.rcode, &answer.addresses[..]), (0, &[Ipv4Addr::LOCALHOST][..]), "{answer:?}");
    // A name that leads to a name: that name's addresses, asked of the resolver.
    let answer = ask(&phone, 5302, "alias.test", A).await;
    assert_eq!((answer.rcode, &answer.addresses[..]), (0, &[Ipv4Addr::LOCALHOST][..]), "{answer:?}");
    // An IPv6 address is no A record (IPv6 is not routed in the tunnel); AAAA is nothing.
    assert_eq!(ask(&phone, 5303, "v6.test", A).await.addresses, Vec::<Ipv4Addr>::new());
    assert_eq!(ask(&phone, 5304, "www.spoofed.test", AAAA).await.addresses, Vec::<Ipv4Addr>::new());
    // A rule that is off spoofs nothing: the resolver is asked, and knows no such name.
    assert_eq!(ask(&phone, 5305, "off.test", A).await.rcode, 3);
    assert_eq!(*asked_for.lock().unwrap(), ["localhost", "off.test"]);

    // The device goes where it was told (asked again: it asks before every connection, and
    // the last name it was told an address for is the connection's), and the exchange is
    // the name's and says why.
    assert_eq!(ask(&phone, 5307, "www.spoofed.test", A).await.addresses, [Ipv4Addr::LOCALHOST]);
    let res = http_get(phone.connect(plain.addr).await, &format!("www.spoofed.test:{}", plain.addr.port()), "/spoofed").await;
    assert_eq!(res.status, 200);
    let entries = tunnel.proxy.entries(1).await;
    let raw = tunnel.proxy.reader().raw(entries[0].seq).unwrap();
    assert_eq!(raw.url, format!("http://www.spoofed.test:{}/spoofed", plain.addr.port()));
    assert!(raw.rules.contains(&"dns#0".to_string()) && raw.notes.iter().any(|n| n.starts_with("dns#0: ") && n.contains("the proxy's DNS answered")), "{raw:#?}");

    // Without --allow-local-targets a device is not taken to this machine's services, be
    // the address the system's or a rule's.
    let guarded = Tunnel::start(|cfg| cfg.local_targets = LocalTargets::FromLoopbackOnly).await;
    guarded.proxy.running().set_rules(geist_core::rules::Rules::from_json(&serde_json::json!({"version": 1, "dns": [{"host": "*.spoofed.test", "to": "127.0.0.1"}]})).unwrap()).unwrap();
    let phone = guarded.phone().await;
    assert_eq!(ask(&phone, 5306, "www.spoofed.test", A).await.addresses, [Ipv4Addr::LOCALHOST]);
    let mut stream = phone.connect(plain.addr).await;
    stream.write_all(format!("GET /guarded HTTP/1.1\r\nHost: www.spoofed.test:{}\r\n\r\n", plain.addr.port()).as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(LONG, stream.read_to_end(&mut answer)).await;
    assert!(!String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
    assert_eq!(plain.seen().len(), 1, "the site was reached from a device that may not go there");
}
