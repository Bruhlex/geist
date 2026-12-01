//! HTTP/3 (stage 6, task 3): the QUIC server side. The clients are `quinn` + `h3` that trust
//! the proxy's CA (or a test site's), on a WireGuard test phone ([`wgpeer`]) or on loopback
//! UDP to the `--h3` listener. The sites are on 127.0.0.1; nothing leaves loopback.

mod common;
#[path = "common/h3.rs"]
mod h3c;
#[path = "common/wgpeer.rs"]
mod wgpeer;

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;
use geist_core::wg::{Peers, WgConfig};
use geist_core::{Config, LocalTargets};
use wgpeer::{DEFAULT_MTU, Phone, Profile};

const LONG: Duration = Duration::from_secs(10);

/// A proxy with a WireGuard endpoint and one peer, "iPhone", and the `--h3` listener.
struct Tunnel {
    proxy: common::TestProxy,
    peers: Peers,
    addr: SocketAddr,
    /// The session's directory: still there when the proxy has stopped.
    dir: std::path::PathBuf,
}

impl Tunnel {
    /// The sites are on 127.0.0.1, which a peer is refused by default: local targets are
    /// allowed here. `ports` are the UDP ports read as QUIC (a site on loopback cannot be on
    /// 443).
    async fn start(ports: &[u16], configure: impl FnOnce(&mut Config)) -> Tunnel {
        let proxy = common::start_proxy(|cfg| {
            cfg.wireguard = Some(WgConfig { listen: "127.0.0.1:0".parse().unwrap(), state: cfg.ca_dir.join("wireguard.json"), host: None });
            cfg.local_targets = LocalTargets::Always;
            cfg.quic.ports = ports.to_vec();
            cfg.quic.listen = Some("127.0.0.1:0".parse().unwrap());
            configure(cfg);
        })
        .await;
        let stack = proxy.running().wireguard().expect("WireGuard was asked for");
        let (peers, addr) = (stack.monitor().peers().clone(), stack.monitor().addr());
        peers.add("iPhone").unwrap();
        let dir = proxy.session_dir();
        Tunnel { proxy, peers, addr, dir }
    }

    async fn phone(&self) -> Phone {
        Phone::join(&Profile::parse(&self.peers.profile("iPhone", &self.addr.to_string()).unwrap()), DEFAULT_MTU).await
    }

    /// Where the `--h3` listener is.
    fn h3(&self) -> SocketAddr {
        self.proxy.running().h3_addr().expect("the --h3 listener was asked for")
    }

    fn lines(&self, kind: &str) -> Vec<Value> {
        let index = std::fs::read_to_string(self.dir.join("index.jsonl")).unwrap();
        index.lines().filter_map(|line| serde_json::from_str::<Value>(line).ok()).filter(|line| line["kind"] == kind).collect()
    }

    /// The index lines of `kind` once `ready` holds of them.
    async fn lines_when(&self, kind: &str, ready: impl Fn(&[Value]) -> bool) -> Vec<Value> {
        for _ in 0..200 {
            let lines = self.lines(kind);
            if ready(&lines) {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the index never had the {kind} lines expected: {:#?}", self.lines(kind));
    }

    fn record(&self, conn: u64) -> Value {
        let path = self.dir.join(format!("raw/conn/{conn:06}.json"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// The record of connection `conn` once `ready` holds of it.
    async fn record_when(&self, conn: u64, ready: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..200 {
            let path = self.dir.join(format!("raw/conn/{conn:06}.json"));
            if let Ok(text) = std::fs::read_to_string(&path)
                && let Ok(record) = serde_json::from_str::<Value>(&text)
                && ready(&record)
            {
                return record;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("connection {conn}'s record never was what was expected: {:#}", self.record(conn));
    }

    fn events(&self, conn: u64) -> Vec<Value> {
        let path = self.dir.join(format!("raw/conn/{conn:06}.events.jsonl"));
        std::fs::read_to_string(path).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

/// A QUIC client on the phone, trusting `roots_pem`.
fn phone_client(phone: &Phone, roots_pem: &str) -> quinn::Endpoint {
    h3c::client_on(Arc::new(phone.udp_socket()), roots_pem)
}

async fn connect(endpoint: &quinn::Endpoint, to: SocketAddr, name: &str) -> quinn::Connection {
    let connecting = endpoint.connect(to, name).unwrap();
    tokio::time::timeout(LONG, connecting).await.expect("no QUIC handshake within 10 s").expect("the QUIC handshake failed")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_h3_request_through_the_tunnel_is_recorded() {
    let origin = common::origin_tls(&["h2"]);
    let port = origin.addr.port();
    let tunnel = Tunnel::start(&[port], |cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let phone = tunnel.phone().await;

    // An app on the phone that trusts the proxy's CA speaks HTTP/3 to the site's address.
    let client = phone_client(&phone, &tunnel.proxy.ca_pem());
    let conn = connect(&client, origin.addr, "localhost").await;
    let mut h3 = h3c::session(conn).await;
    let res = h3c::get(&mut h3, &format!("https://localhost:{port}/hello")).await;
    assert_eq!((res.status, &res.body[..]), (200, &b"ok"[..]));

    let entries = tunnel.proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["status"].as_u64(), line["proto"].as_str()), (Some("http"), Some(200), Some("HTTP/3")), "{line}");
    assert_eq!(line["url"], format!("https://localhost:{port}/hello").as_str());
    assert!(line["client"].as_str().unwrap().starts_with(&format!("{}:", phone.address)), "{line}");
    let raw = tunnel.proxy.reader().raw(entries[0].seq).unwrap();
    // The first request of a connection is on its stream 0.
    assert_eq!((raw.stream, raw.req_headers_normalised), (Some(0), true));
    let conn = raw.conn.expect("the exchange names no connection");

    let record = tunnel.record_when(conn, |r| r["end"].is_null() && r["alpn"] == "h3").await;
    assert_eq!(record["transport"], "quic", "{record:#}");
    assert_eq!(record["via"], serde_json::json!({"kind": "wireguard", "peer": "iPhone"}));
    assert_eq!((record["intercepted"].as_bool(), record["target"].as_str()), (Some(true), Some(origin.addr.to_string().as_str())));
    assert_eq!(record["client_hello"]["sni"], "localhost");
    // The site got the request, over HTTP/2.
    let seen = origin.seen();
    assert_eq!((seen.len(), seen[0].version.as_str(), seen[0].target.as_str()), (1, "HTTP/2.0", "/hello"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_quic_hello_and_transport_parameters_are_in_the_connection_record() {
    let origin = common::origin_tls(&["h2"]);
    let port = origin.addr.port();
    let tunnel = Tunnel::start(&[port], |cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;

    // A browser the proxy launched: every name leads to the `--h3` listener.
    let tap = h3c::Tap::new();
    let client = h3c::client_on(tap.clone(), &tunnel.proxy.ca_pem());
    let conn = connect(&client, tunnel.h3(), "localhost").await;
    let mut h3 = h3c::session(conn).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{port}/one")).await.status, 200);

    let entries = tunnel.proxy.entries(1).await;
    let conn = tunnel.proxy.reader().raw(entries[0].seq).unwrap().conn.unwrap();
    let record = tunnel.record_when(conn, |r| !r["identity"].is_null()).await;
    // What the client sent, read off its own socket.
    let sent = tap.sent.lock().unwrap().clone();
    let hello = h3c::hello_of(&sent);
    let (dcid, scid) = h3c::connection_ids(&sent[0]);
    let params = geist_fingerprint::quic::transport_parameters(&hello).unwrap();

    assert_eq!(record["transport"], "quic", "{record:#}");
    assert_eq!(record["via"], "h3");
    let quic = &record["quic"];
    assert_eq!(quic["version"], "0x00000001");
    assert_eq!((quic["dcid"].as_str(), quic["scid"].as_str()), (Some(h3c::hex(&dcid).as_str()), Some(h3c::hex(&scid).as_str())));
    let recorded: Vec<(u64, String)> = quic["transport_parameters"].as_array().unwrap().iter().map(|p| (p[0].as_u64().unwrap(), p[1].as_str().unwrap().to_string())).collect();
    assert_eq!(recorded, params.iter().map(|(id, value)| (*id, h3c::hex(value))).collect::<Vec<_>>());
    assert_eq!(quic["retry"], false);
    // The hello byte for byte, and its fingerprints: JA4 for QUIC, `q`.
    let ch = &record["client_hello"];
    assert_eq!(BASE64.decode(ch["raw"].as_str().unwrap()).unwrap(), hello);
    assert!(ch["record_version"].is_null(), "a QUIC hello came in no TLS record: {ch:#}");
    let parsed = geist_fingerprint::ClientHello::from_recorded(&hello, 0x0303).unwrap();
    assert_eq!(ch["ja4"], parsed.ja4_with(geist_fingerprint::Transport::Quic).ja4.as_str());
    assert!(ch["ja4"].as_str().unwrap().starts_with("q13"), "{}", ch["ja4"]);
    assert_eq!(ch["ja3"], parsed.ja3().text.as_str());
    assert_eq!(record["alpn"], "h3");
    assert_eq!(record["server"]["alpn"], "h3");
    // The leaf and, after it, the CA: a client that pins the CA's key finds it in the chain.
    let chain = record["server"]["certificate_der"].as_array().unwrap();
    assert_eq!(chain.len(), 2, "{record:#}");

    // The index line of the connection: JA4 with `q`.
    let conn_lines = tunnel.lines_when("conn", |lines| !lines.is_empty()).await;
    assert_eq!(conn_lines[0]["ja4"], ch["ja4"]);
    assert_eq!(conn_lines[0]["transport"], "quic");

    // The packets, as they went: the first ones in are the client's Initial packets.
    let events = tunnel.events(conn);
    let quic_events: Vec<&Value> = events.iter().filter(|e| e["kind"] == "quic").collect();
    let first = quic_events.iter().find(|e| e["dir"] == "in").unwrap();
    assert_eq!((first["packet"].as_str(), first["length"].as_u64()), (Some("initial"), Some(sent[0].len() as u64)), "{events:#?}");
    for kind in ["initial", "handshake", "1rtt"] {
        assert!(quic_events.iter().any(|e| e["dir"] == "out" && e["packet"] == kind), "no {kind} packet out: {events:#?}");
    }
    assert!(quic_events.iter().filter(|e| e["dir"] == "in" && e["packet"].is_string()).count() <= 64);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passthrough_host_keeps_its_quic_untouched() {
    // The site's own HTTP/3, under its own CA: only that CA gets a client's handshake through.
    let site = h3c::h3_site(false);
    let tunnel = Tunnel::start(&[site.addr.port()], |cfg| cfg.passthrough = vec!["localhost".to_string()]).await;
    let phone = tunnel.phone().await;
    let client = phone_client(&phone, &site.root_pem);
    let conn = connect(&client, site.addr, "localhost").await;
    let mut h3 = h3c::session(conn.clone()).await;
    let res = h3c::get(&mut h3, &site.url("/pinned")).await;
    assert_eq!((res.status, res.header("x-site").as_deref()), (200, Some("h3")));
    assert_eq!(site.seen()[0].uri, site.url("/pinned"));
    conn.close(0u32.into(), b"done");
    drop(client);

    // No exchange: the proxy read nothing. The flow says why it was passed on (when it
    // ends: here, at the stop), and the connection's record has the hello all the same.
    let mut tunnel = tunnel;
    tunnel.proxy.running.take().unwrap().stop().await;
    let flows = tunnel.lines("udp");
    let flow = flows.iter().find(|f| f["dst"] == site.addr.to_string().as_str()).expect("no line for the flow");
    assert_eq!((flow["dst"].as_str(), flow["reason"].as_str()), (Some(site.addr.to_string().as_str()), Some("passthrough")), "{flow}");
    assert!(flow["packets_out"].as_u64().unwrap() >= 2 && flow["packets_in"].as_u64().unwrap() >= 2, "{flow}");
    let record = tunnel.record(flow["conn"].as_u64().expect("the flow names no connection"));
    assert_eq!((record["transport"].as_str(), record["intercepted"].as_bool()), (Some("quic"), Some(false)), "{record:#}");
    assert_eq!(record["client_hello"]["sni"], "localhost");
    assert!(record["client_hello"]["ja4"].as_str().unwrap().starts_with('q'));
    assert!(tunnel.lines("http").is_empty(), "{:?}", tunnel.lines("http"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_version_is_passed_through() {
    let echo = h3c::udp_echo_site().await;
    let tunnel = Tunnel::start(&[echo.addr.port()], |_| {}).await;
    let phone = tunnel.phone().await;
    let SocketAddr::V4(to) = echo.addr else { unreachable!() };

    // A long header of a version nobody speaks (one set aside for greasing, RFC 9000 15).
    let mut datagram = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
    datagram.resize(1200, 0x55);
    phone.udp_send(40000, to, &datagram);
    let back = phone.recv_other(LONG).await.expect("nothing came back through the tunnel");
    let (from, from_port, _, _, payload) = wgpeer::udp_of(&back);
    // The site's echo, unchanged: the proxy answered nothing itself (no Version Negotiation).
    assert_eq!((SocketAddrV4::new(from, from_port), &payload), (to, &datagram));
    assert_eq!(echo.got.lock().unwrap().as_slice(), [datagram.clone()]);
    assert_eq!(phone.recv_other(Duration::from_millis(300)).await, None);

    // At the `--h3` listener there is nowhere to pass it on to: nothing answers at all.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&datagram, tunnel.h3()).await.unwrap();
    let mut buf = [0u8; 2048];
    assert!(tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buf)).await.is_err(), "the listener answered a version it does not speak");

    // Both say why: the listener at once, the tunnel's flow when it ends (here: at the stop).
    let quic = tunnel.lines_when("quic", |lines| !lines.is_empty()).await;
    assert!(quic[0]["reason"].as_str().unwrap().contains("0x1a2a3a4a"), "{quic:?}");
    assert!(quic[0]["client"].as_str().unwrap().starts_with("127.0.0.1:"), "{quic:?}");
    let mut tunnel = tunnel;
    tunnel.proxy.running.take().unwrap().stop().await;
    let flows = tunnel.lines("udp");
    let flow = flows.iter().find(|f| f["dst"] == echo.addr.to_string().as_str()).expect("no line for the flow");
    assert!(flow["reason"].as_str().unwrap().contains("0x1a2a3a4a"), "{flow}");
    assert_eq!((flow["packets_out"].as_u64(), flow["packets_in"].as_u64()), (Some(1), Some(1)), "{flow}");
}

#[tokio::test(flavor = "multi_thread")]
async fn initial_floods_are_answered_within_the_amplification_limit() {
    let origin = common::origin_tls(&["h2"]);
    let tunnel = Tunnel::start(&[], |cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let listener = tunnel.h3();
    let flood = 3 * geist_core::quic::RETRY_WHEN_HANDSHAKING;

    // First Initials of as many connections, each sent from an address of its own that never
    // says another word: what a flood with spoofed sources looks like to the proxy.
    let initials = h3c::first_initials(flood, listener, "localhost", &tunnel.proxy.ca_pem()).await;
    let mut sources = Vec::new();
    for initial in &initials {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(initial, listener).await.unwrap();
        sources.push(socket);
    }
    // Meanwhile a real client still gets through.
    let client = h3c::loopback_client(&tunnel.proxy.ca_pem());
    let conn = connect(&client, listener, "localhost").await;
    let mut h3 = h3c::session(conn).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{}/during", origin.addr.port())).await.status, 200);

    // What each source got back in the next moment.
    let mut retried = 0;
    for (socket, initial) in sources.iter().zip(&initials) {
        let mut got: Vec<Vec<u8>> = Vec::new();
        let mut buf = vec![0u8; 2048];
        while let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(150), socket.recv_from(&mut buf)).await {
            got.push(buf[..n].to_vec());
        }
        let bytes: usize = got.iter().map(Vec::len).sum();
        let shapes: Vec<(usize, u8)> = got.iter().map(|d| (d.len(), d[0])).collect();
        assert!(bytes <= 3 * initial.len(), "a source that sent {} bytes was sent {bytes}: {shapes:x?}", initial.len());
        // A Retry: a long header of version 1, type 3.
        if !got.is_empty() && got.iter().all(|d| d[0] & 0xf0 == 0xf0 && d[1..5] == [0, 0, 0, 1]) {
            retried += 1;
        }
    }
    assert!(retried >= flood - geist_core::quic::RETRY_WHEN_HANDSHAKING - 1, "only {retried} of {flood} sources were asked to prove their address");
}

#[tokio::test(flavor = "multi_thread")]
async fn zero_rtt_is_never_accepted() {
    // A site that hands out tickets and takes 0-RTT: the client has been there before the
    // proxy came between them, and keeps a ticket of the site's.
    let site = h3c::h3_site(true);
    let origin = common::origin_tls(&["h2"]);
    let tunnel = Tunnel::start(&[], |cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let mut tls = h3c::tls_client(&format!("{}{}", site.root_pem, tunnel.proxy.ca_pem()));
    tls.enable_early_data = true;
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(h3c::client_config(tls));
    let first = connect(&client, site.addr, "localhost").await;
    let mut h3 = h3c::session(first.clone()).await;
    assert_eq!(h3c::get(&mut h3, &site.url("/visit")).await.status, 200);
    first.close(0u32.into(), b"");
    // The ticket arrives after the handshake.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Now through the proxy, with the site's ticket: the client sends early data.
    let (conn, accepted) = client.connect(tunnel.h3(), "localhost").unwrap().into_0rtt().unwrap_or_else(|_| panic!("the client had no ticket to try 0-RTT with"));
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    let early = send.write_all(b"\x01\x10not a request the site may see").await;
    let accepted = tokio::time::timeout(LONG, accepted).await.expect("the handshake did not finish");
    assert!(!accepted, "0-RTT was accepted");
    assert!(early.is_err() || send.write_all(b"more").await.is_err(), "early data could be written on after 0-RTT was refused");
    // The connection itself goes on in 1-RTT.
    let mut h3 = h3c::session(conn.clone()).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{}/after", origin.addr.port())).await.status, 200);
    assert_eq!(origin.seen().iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/after"], "early data went to the site");
    conn.close(0u32.into(), b"");

    // And the proxy hands out no ticket of its own: a second connection to a name only the
    // proxy has answered for has nothing to try 0-RTT with.
    let other = connect(&client, tunnel.h3(), "127.0.0.1").await;
    let mut h3 = h3c::session(other.clone()).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://127.0.0.1:{}/one", origin.addr.port())).await.status, 200);
    other.close(0u32.into(), b"");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(client.connect(tunnel.h3(), "127.0.0.1").unwrap().into_0rtt().is_err(), "the proxy issued a session ticket");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_migrating_client_is_followed_or_closed_cleanly() {
    let origin = common::origin_tls(&["h2"]);
    let port = origin.addr.port();
    let tunnel = Tunnel::start(&[port], |cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;

    // In the tunnel: the app's socket moves to another port, as on a change of network.
    let phone = tunnel.phone().await;
    let client = phone_client(&phone, &tunnel.proxy.ca_pem());
    let conn = connect(&client, origin.addr, "localhost").await;
    let mut h3 = h3c::session(conn.clone()).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{port}/before")).await.status, 200);
    client.rebind_abstract(Arc::new(phone.udp_socket())).unwrap();
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{port}/after")).await.status, 200);

    // At the listener: the client's address changes.
    let local = h3c::loopback_client(&tunnel.proxy.ca_pem());
    let moving = connect(&local, tunnel.h3(), "localhost").await;
    let mut h3b = h3c::session(moving.clone()).await;
    assert_eq!(h3c::get(&mut h3b, &format!("https://localhost:{port}/before")).await.status, 200);
    local.rebind(std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
    assert_eq!(h3c::get(&mut h3b, &format!("https://localhost:{port}/after")).await.status, 200);

    // Each connection's two requests are on one record.
    let entries = tunnel.proxy.entries(4).await;
    let raws: Vec<_> = entries.iter().map(|e| tunnel.proxy.reader().raw(e.seq).unwrap()).collect();
    let tunnelled: Vec<_> = raws.iter().filter(|r| r.client.starts_with(&phone.address.to_string())).collect();
    let listened: Vec<_> = raws.iter().filter(|r| r.client.starts_with("127.0.0.1")).collect();
    assert_eq!((tunnelled.len(), listened.len()), (2, 2), "{raws:#?}");
    assert_eq!(tunnelled[0].conn, tunnelled[1].conn);
    assert_eq!(listened[0].conn, listened[1].conn);
    assert!(raws.iter().all(|r| r.outcome == "complete"), "{raws:#?}");
    assert!(conn.close_reason().is_none() && moving.close_reason().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_closes_quic_connections_with_an_application_close() {
    let origin = common::origin_tls(&["h2"]);
    let port = origin.addr.port();
    let mut tunnel = Tunnel::start(&[port], |cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let phone = tunnel.phone().await;
    let client = phone_client(&phone, &tunnel.proxy.ca_pem());
    let tunnelled = connect(&client, origin.addr, "localhost").await;
    let mut h3 = h3c::session(tunnelled.clone()).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{port}/one")).await.status, 200);
    let local = h3c::loopback_client(&tunnel.proxy.ca_pem());
    let listened = connect(&local, tunnel.h3(), "localhost").await;
    let mut h3b = h3c::session(listened.clone()).await;
    // A request that is still waiting for its site when the proxy stops.
    let waiting = tokio::spawn(async move { h3c::request(&mut h3b, "GET", &format!("https://localhost:{port}/hang"), &[], b"").await });
    tunnel.proxy.entries(1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let began = std::time::Instant::now();
    let running = tunnel.proxy.running.take().unwrap();
    running.stop().await;
    for conn in [&tunnelled, &listened] {
        let why = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await.expect("the client was not told the connection ended");
        match why {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, quinn::VarInt::from_u32(geist_core::quic::CLOSE_CODE), "{close:?}");
                assert_eq!(&close.reason[..], geist_core::quic::CLOSE_REASON.as_bytes());
            }
            other => panic!("the connection ended otherwise than by the proxy's application close: {other:?}"),
        }
    }
    assert!(began.elapsed() < Duration::from_secs(3), "the close took {:?}", began.elapsed());
    // The request in flight learnt of it as the connection's end, not a reset of its stream.
    let error = waiting.await.unwrap().expect_err("the request was answered");
    assert!(error.contains("ApplicationClose") || error.contains("H3_NO_ERROR") || error.contains("closed"), "{error}");
}

/// A client takes at most its share of the proxy's connections (half of them), as a device
/// does over TCP: beyond, a QUIC connection is refused, and the index says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_cannot_take_every_place() {
    let origin = common::origin_tls(&["h2"]);
    let tunnel = Tunnel::start(&[], |cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.limits.max_connections = 4;
    })
    .await;
    let client = h3c::loopback_client(&tunnel.proxy.ca_pem());
    let first = connect(&client, tunnel.h3(), "localhost").await;
    let second = connect(&client, tunnel.h3(), "localhost").await;
    let refused = tokio::time::timeout(LONG, client.connect(tunnel.h3(), "localhost").unwrap()).await.expect("no answer within 10 s");
    match refused {
        Err(quinn::ConnectionError::ConnectionClosed(close)) => assert_eq!(close.error_code, quinn::TransportErrorCode::CONNECTION_REFUSED, "{close:?}"),
        other => panic!("a third connection of one client was not refused: {other:?}"),
    }
    let lines = tunnel.lines_when("quic", |lines| !lines.is_empty()).await;
    assert!(lines[0]["reason"].as_str().unwrap().contains("refused"), "{lines:?}");
    // One that ends gives its place back.
    first.close(0u32.into(), b"");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let again = connect(&client, tunnel.h3(), "localhost").await;
    let mut h3 = h3c::session(again).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{}/again", origin.addr.port())).await.status, 200);
    drop(second);
}
