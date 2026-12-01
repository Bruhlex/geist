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
        self.phone_named("iPhone").await
    }

    async fn phone_named(&self, name: &str) -> Phone {
        Phone::join(&Profile::parse(&self.peers.profile(name, &self.addr.to_string()).unwrap()), DEFAULT_MTU).await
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
    // One that ends gives its place back: by the time its record says it ended (the first
    // connection's record is the first one).
    first.close(0u32.into(), b"");
    tunnel.record_when(1, |record| !record["end"].is_null()).await;
    let again = connect(&client, tunnel.h3(), "localhost").await;
    let mut h3 = h3c::session(again).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{}/again", origin.addr.port())).await.status, 200);
    drop(second);
}

/// Room in this test process for `n` sockets more than it has: a flood from thousands of
/// ports of its own is thousands of sockets held open at once.
fn room_for_sockets(n: u64) {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit and setrlimit with a valid resource and a struct of this process's.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        let wanted = (limit.rlim_cur + n).min(limit.rlim_max);
        if wanted > limit.rlim_cur {
            libc::setrlimit(libc::RLIMIT_NOFILE, &libc::rlimit { rlim_cur: wanted, rlim_max: limit.rlim_max });
        }
    }
}

/// A connection ID of its own for flood datagram `n`.
fn cid(n: u32) -> Vec<u8> {
    [&n.to_be_bytes()[..], &[0x5a; 4]].concat()
}

/// A flood of Initials too short to be a client's (under 1200 bytes, which a server discards:
/// RFC 9000 14.1) from 9,400 ports of one address, what one script sends: 8,300 with a whole
/// ClientHello in them, then 1,100 with one CRYPTO byte at offset 65534. The proxy keeps
/// nothing of them: a client that comes right after is answered at once (the first took
/// every way back for half a minute), and none of them is a line in the index (the others
/// were one each, and 128 KiB each while they were decided about).
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_short_initials_leaves_nothing_behind() {
    room_for_sockets(10_000);
    let origin = common::origin_tls(&["h2"]);
    let tunnel = Tunnel::start(&[], |cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let listener = tunnel.h3();
    let hello = h3c::quic_hello("localhost", &tunnel.proxy.ca_pem()).await;
    let mut sockets = Vec::new();
    for n in 0..9_400u32 {
        let frames = if n < 8_300 { h3c::crypto_frame(0, &hello) } else { h3c::crypto_frame(65_534, &[1]) };
        let datagram = h3c::seal_initial(&cid(n), &frames, 0);
        assert!(datagram.len() < 1200, "{} bytes", datagram.len());
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = socket.send_to(&datagram, listener);
        sockets.push(socket);
        // As fast as the listener takes them, not faster than the system's buffer holds.
        if n % 200 == 199 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    let client = h3c::loopback_client(&tunnel.proxy.ca_pem());
    let conn = connect(&client, listener, "localhost").await;
    let mut h3 = h3c::session(conn).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{}/after-the-flood", origin.addr.port())).await.status, 200);
    // What was being decided about is given up after two seconds: by then nothing of the
    // flood was, and nothing of it is said.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let said = tunnel.lines("quic");
    assert!(said.len() <= geist_core::quic::NOT_ANSWERED_LINES as usize, "{} lines, the first: {:?}", said.len(), said.first());
    drop(sockets);
}

/// What the listener does not answer (here: a version nobody speaks, from 300 ports of one
/// address) is said in the index a few times, and then the rest of the while is one line
/// that counts it.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_listener_does_not_answer_is_said_a_few_times_then_counted() {
    let tunnel = Tunnel::start(&[], |_| {}).await;
    let mut datagram = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
    datagram.resize(1200, 0x55);
    let mut sockets = Vec::new();
    for n in 0..300 {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(&datagram, tunnel.h3()).await.unwrap();
        sockets.push(socket);
        if n % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    let counted = |lines: &[Value]| lines.iter().map(|line| line["count"].as_u64().unwrap_or(1)).sum::<u64>();
    let lines = tunnel.lines_when("quic", |lines| counted(lines) >= 300).await;
    assert_eq!(counted(&lines), 300, "{lines:#?}");
    assert!(lines.len() <= geist_core::quic::NOT_ANSWERED_LINES as usize + 1, "{} lines for 300 clients", lines.len());
    let count = lines.iter().find(|line| line["count"].is_u64()).expect("no line counts the rest");
    assert_eq!(count["client"], "127.0.0.1", "{count}");
    let why = count["reason"].as_str().unwrap();
    assert!(why.starts_with("not answered") && why.contains("0x1a2a3a4a") && why.contains(&count["count"].to_string()), "{count}");
}

/// One device cannot crowd another out of the QUIC side. A phone that opens more connections
/// than its share of what waits for the QUIC stack, and then more flows whose hello never
/// comes together than the proxy decides about at once, leaves room for a tablet: the
/// tablet's connection is decided and answered at once each time. What the phone has no
/// room for beyond its share goes on to the site untouched, as an unread flow would.
#[tokio::test(flavor = "multi_thread")]
async fn one_device_cannot_crowd_another_out_of_quic() {
    let origin = common::origin_tls(&["h2"]);
    let tunnel = Tunnel::start(&[origin.addr.port()], |cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    tunnel.peers.add("iPad").unwrap();
    let (phone, tablet) = (tunnel.phone().await, tunnel.phone_named("iPad").await);
    let SocketAddr::V4(site) = origin.addr else { unreachable!() };
    let hello = h3c::quic_hello("localhost", &tunnel.proxy.ca_pem()).await;
    let client = phone_client(&tablet, &tunnel.proxy.ca_pem());

    // Whole hellos from 600 ports, never gone on with: beyond its share of what waits for
    // the QUIC stack, the phone's connections are passed on to the site untouched.
    for n in 0..600u32 {
        phone.udp_send(40_000 + n as u16, site, &h3c::seal_initial(&cid(10_000 + n), &h3c::crypto_frame(0, &hello), 1250));
        if n % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    }
    let began = std::time::Instant::now();
    let conn = connect(&client, origin.addr, "localhost").await;
    assert!(began.elapsed() < Duration::from_millis(1500), "the tablet waited {:?} for the phone's connections", began.elapsed());
    let mut h3 = h3c::session(conn.clone()).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{}/still-room", origin.addr.port())).await.status, 200);
    conn.close(0u32.into(), b"");

    // Hellos without their first byte, never whole: more of them than the proxy decides
    // about at once (1,024), from one device.
    for n in 0..1_100u32 {
        phone.udp_send(20_000 + n as u16, site, &h3c::seal_initial(&cid(n), &h3c::crypto_frame(1, &hello[1..]), 1250));
        if n % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    }
    let began = std::time::Instant::now();
    let conn = connect(&client, origin.addr, "localhost").await;
    assert!(began.elapsed() < Duration::from_millis(1500), "the tablet waited {:?} for the phone's flows", began.elapsed());
    conn.close(0u32.into(), b"");

    let mut tunnel = tunnel;
    tunnel.proxy.running.take().unwrap().stop().await;
    let passed: Vec<Value> = tunnel.lines("udp").into_iter().filter(|flow| flow["reason"].as_str().is_some_and(|why| why.contains("no room"))).collect();
    assert!(!passed.is_empty(), "nothing of the phone's was passed on for want of room: {:#?}", tunnel.lines("udp").first());
    assert!(passed.iter().all(|flow| flow["peer"] == "iPhone"), "{passed:#?}");
}

/// A device's share of the proxy's connections is one, whichever transport: its TCP
/// connections in the tunnel and its QUIC connections count together. With eight places a
/// device has four: three over TCP and one over QUIC are all it gets, a fifth is refused
/// over QUIC and waits over TCP; one that ends gives its place to either.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_has_one_share_over_tcp_and_quic_together() {
    let origin = common::origin_tls(&["h2"]);
    let plain = common::origin_raw_h1();
    let tunnel = Tunnel::start(&[origin.addr.port()], |cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.limits.max_connections = 8;
    })
    .await;
    let phone = tunnel.phone().await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(phone.connect(plain.addr).await);
    }
    let client = phone_client(&phone, &tunnel.proxy.ca_pem());
    let first = connect(&client, origin.addr, "localhost").await;
    let refused = tokio::time::timeout(LONG, client.connect(origin.addr, "localhost").unwrap()).await.expect("no answer within 10 s");
    match refused {
        Err(quinn::ConnectionError::ConnectionClosed(close)) => assert_eq!(close.error_code, quinn::TransportErrorCode::CONNECTION_REFUSED, "{close:?}"),
        other => panic!("a fifth connection of the device, over QUIC beside three over TCP, was not refused: {other:?}"),
    }
    assert!(phone.connect_within(plain.addr, Duration::from_millis(1500)).await.is_err(), "a fifth connection of the device was taken over TCP");

    // A TCP connection that ends gives its place back: QUIC takes it.
    drop(held.pop());
    let deadline = std::time::Instant::now() + LONG;
    let again = loop {
        match tokio::time::timeout(LONG, client.connect(origin.addr, "localhost").unwrap()).await {
            Ok(Ok(conn)) => break conn,
            _ if std::time::Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(100)).await,
            other => panic!("the place given back over TCP was not given to QUIC: {other:?}"),
        }
    };
    let mut h3 = h3c::session(again).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://localhost:{}/shared", origin.addr.port())).await.status, 200);
    drop((first, held));
}
