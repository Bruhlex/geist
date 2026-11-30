//! WireGuard capture: the endpoint (stage 5, task 1). The "phone" is a second WireGuard
//! endpoint in this process ([`wgpeer`]); nothing leaves loopback.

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
        let endpoint = Endpoint::bind(&WgConfig { listen: "127.0.0.1:0".parse().unwrap(), state }, peers.clone()).await.unwrap();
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
    let tablet = peers.add("Anna's iPad").unwrap();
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
    assert_eq!(json.as_object().unwrap().keys().collect::<Vec<_>>(), ["version", "server", "subnet", "peers"]);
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
        ("Anna's iPad", tablet.address, tablet.public_key, tablet.created.as_str()),
    ]);
    assert_eq!(again.server_public_key().to_vec(), BASE64.decode(json["server"]["public_key"].as_str().unwrap()).unwrap());
    assert_eq!(again.profile("iPhone", "192.0.2.1:51820").unwrap(), profile);
    assert_eq!(std::fs::read_to_string(&state).unwrap(), text, "loading changed the file");

    // Names are one per peer and fit on a line; an address that became free is given again.
    for bad in ["iPhone", "", "  ", "two\nlines", &"x".repeat(200)] {
        let refused = again.add(bad).expect_err("a name that must be refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput, "{bad:?}: {refused}");
    }
    assert!(again.remove("iPhone").unwrap());
    assert!(!again.remove("iPhone").unwrap());
    assert_eq!(again.profile("iPhone", "192.0.2.1:51820"), None);
    assert_eq!(again.add("Pixel").unwrap().address, Ipv4Addr::new(10, 77, 0, 2));
    assert_eq!(Peers::load(&state).unwrap().list().iter().map(|p| p.name.clone()).collect::<Vec<_>>(), ["Anna's iPad", "Pixel"]);

    // A file that is not the state is an error that names the file and shows nothing of it.
    std::fs::write(&state, format!("{{\"version\":1,\"server\":{{\"private_key\":\"{}\"", "c2VjcmV0")).unwrap();
    let broken = Peers::load(&state).map(|_| ()).expect_err("half a file was read as the state");
    assert!(broken.to_string().contains("wireguard.json") && !broken.to_string().contains("c2VjcmV0"), "{broken}");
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
