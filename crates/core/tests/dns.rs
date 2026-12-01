//! DNS spoofing (stage 7, task 2): a name the rules spoof is resolved by them on every path
//! that resolves a name, and nowhere else; what it leads to is held to the local-target rule
//! like any other address; the record says so. The names are made up under `.test`, which
//! no resolver answers: only a rule makes them reach the sites of these tests, all on
//! 127.0.0.1. (The WireGuard DNS and the launched browser have theirs in `wireguard.rs` and
//! `browser.rs`, where their harnesses are.)

mod common;
#[path = "common/h3.rs"]
mod h3c;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use geist_core::replay::{ComposeRequest, ReplayIdentity};
use geist_core::{Config, H3Upstream, LocalTargets, Proxy};

/// A proxy whose rule file holds `rules`.
async fn proxy_with(rules: Value, configure: impl FnOnce(&mut Config)) -> TestProxy {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path());
    configure(&mut cfg);
    let file = tmp.path().join("rules.json");
    std::fs::write(&file, rules.to_string()).unwrap();
    cfg.rules = Some(file);
    let running = Proxy::start(cfg).await.unwrap();
    TestProxy { addr: running.http_addr(), running: Some(running), tmp }
}

/// A site that sends back what it is sent.
async fn echo_site() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 || tcp.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Bytes through a connection to the echo site, and what came back.
async fn echoed(mut io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) -> Vec<u8> {
    io.write_all(b"\x00spoofed").await.unwrap();
    let mut back = vec![0u8; 8];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut back)).await.expect("nothing came back").unwrap();
    back
}

/// A SOCKS5 connection to `host:port` by name, once the proxy has said it is made.
async fn socks_by_name(socks: SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut tcp = TcpStream::connect(socks).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut choice = [0u8; 2];
    tcp.read_exact(&mut choice).await.unwrap();
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], [5, 0], "the SOCKS5 connect was refused: {reply:?}");
    tcp
}

/// What the record of every entry says of the DNS rules: the rule ids of an exchange, or
/// whether a tunnel's line names the rule.
fn noted(proxy: &TestProxy, entry: &geist_core::session::IndexEntry, id: &str) -> bool {
    match entry.kind.as_str() {
        "tunnel" => entry.json["reason"].as_str().unwrap().contains(&format!("{id}: ")),
        _ => {
            let raw = proxy.reader().raw(entry.seq).unwrap();
            raw.rules.iter().any(|rule| rule == id) && raw.notes.iter().any(|note| note.starts_with(&format!("{id}: ")) && note.contains("resolved by the DNS rule"))
        }
    }
}

const NAMES: &[&str] = &["*.spoofed.test", "localhost", "127.0.0.1"];

#[tokio::test(flavor = "multi_thread")]
async fn a_spoofed_name_is_used_by_every_path_that_resolves() {
    let plain = origin_raw_h1();
    let tls = origin_tls_for(&["h2", "http/1.1"], NAMES);
    let quic = h3c::h3_site_for(NAMES);
    let echo = echo_site().await;
    let upgrade = origin_upgrade_echo(false);
    let rules = json!({"version": 1, "dns": [
        {"host": "*.spoofed.test", "to": "127.0.0.1"},
        {"host": "named.test", "to": "localhost"}]});
    let roots = format!("{}{}", tls.root_pem, quic.root_pem);
    let proxy = proxy_with(rules.clone(), |cfg| {
        cfg.upstream.extra_roots_pem = Some(roots.clone());
        cfg.socks = Some("127.0.0.1:0".parse().unwrap());
        cfg.quic.listen = Some("127.0.0.1:0".parse().unwrap());
    })
    .await;
    let (plain_port, tls_port) = (plain.addr.port(), tls.addr.port());

    // HTTP/1, by an address it is spoofed to and by a name it is spoofed to.
    for (host, path) in [("www.spoofed.test", "/h1"), ("named.test", "/named")] {
        let request = format!("GET http://{host}:{plain_port}{path} HTTP/1.1\r\nHost: {host}:{plain_port}\r\nConnection: close\r\n\r\n");
        let answer = raw_exchange(proxy.addr, "GET", request.as_bytes()).await;
        assert_eq!(answer.status, 200, "{host}: {}", answer.head);
    }
    // HTTP/2 inside TLS to the name (the ALPN probe dials it too).
    let tcp = connect_through(proxy.addr, &format!("h2.spoofed.test:{tls_port}")).await;
    let tls_client = tls_connect(tcp, &proxy.ca_pem(), "h2.spoofed.test", &["h2"]).await.unwrap();
    assert_eq!(tls_client.get_ref().1.alpn_protocol(), Some(&b"h2"[..]), "the probe did not find the site speaks HTTP/2");
    let (send, connection) = h2::client::handshake(tls_client).await.unwrap();
    tokio::spawn(connection);
    let mut send = send.ready().await.unwrap();
    let (response, _) = send.send_request(http::Request::get(format!("https://h2.spoofed.test:{tls_port}/h2")).body(()).unwrap(), true).unwrap();
    assert_eq!(response.await.unwrap().status(), 200);
    // HTTP/3 at the `--h3` listener, on to the site over TCP.
    let client = h3c::loopback_client(&proxy.ca_pem());
    let conn = client.connect(proxy.running().h3_addr().unwrap(), "h3.spoofed.test").unwrap().await.unwrap();
    let mut h3 = h3c::session(conn).await;
    assert_eq!(h3c::get(&mut h3, &format!("https://h3.spoofed.test:{tls_port}/h3")).await.status, 200);
    // A tunnel by name that is not read, and SOCKS by name.
    assert_eq!(echoed(connect_through(proxy.addr, &format!("tunnel.spoofed.test:{}", echo.port())).await).await, b"\x00spoofed");
    let socks = proxy.running().socks_addr().unwrap();
    assert_eq!(echoed(socks_by_name(socks, "socks.spoofed.test", echo.port()).await).await, b"\x00spoofed");
    // An upgrade, which the proxy dials itself.
    let mut io = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    let host = format!("ws.spoofed.test:{}", upgrade.addr.port());
    io.write_all(format!("GET http://{host}/socket HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").as_bytes()).await.unwrap();
    let (head, text) = read_response_head(&mut io).await.unwrap();
    assert_eq!(head.status, 101, "{text}");
    drop(io);
    // A request of the proxy's own (Compose; Repeat goes the same way).
    let composed = ComposeRequest { method: "GET".into(), url: format!("http://compose.spoofed.test:{plain_port}/compose"), headers: Vec::new(), body: Vec::new(), proto: None };
    proxy.running().compose(composed, ReplayIdentity::Recorded).await.unwrap();

    // Every site got what was meant for it, by the name it was asked for.
    let entries = proxy.entries(8).await;
    let targets: Vec<String> = plain.seen().iter().map(|seen| format!("{} {}", seen.target, String::from_utf8_lossy(seen.header("host").unwrap_or_default()))).collect();
    assert_eq!(targets.len(), 3, "{targets:?}");
    for wanted in [format!("/h1 www.spoofed.test:{plain_port}"), format!("/named named.test:{plain_port}"), format!("/compose compose.spoofed.test:{plain_port}")] {
        assert!(targets.contains(&wanted), "{wanted} is not among {targets:?}");
    }
    assert_eq!(tls.seen().iter().map(|seen| seen.target.clone()).collect::<Vec<_>>(), ["/h2", "/h3"]);
    assert_eq!(upgrade.heads().len(), 1);
    // And every one says which rule resolved its name.
    for entry in &entries {
        let id = if entry.json["url"].as_str().is_some_and(|url| url.contains("named.test")) { "dns#1" } else { "dns#0" };
        assert!(noted(&proxy, entry, id), "{id} is not named: {}", entry.line);
    }
    // The probe found the site where the rule says it is: no exchange says it failed.
    for entry in entries.iter().filter(|entry| entry.kind == "http") {
        let raw = proxy.reader().raw(entry.seq).unwrap();
        assert!(!raw.notes.iter().any(|note| note.contains("ALPN probe")), "{:?}", raw.notes);
        if raw.url.contains("/h1") {
            assert_eq!(raw.remote_addr.as_deref(), Some(plain.addr.to_string().as_str()));
        }
    }

    // HTTP/3 on to the site over QUIC (a proxy of its own: that is how it is started).
    let over_quic = proxy_with(rules, |cfg| {
        cfg.upstream.extra_roots_pem = Some(roots.clone());
        cfg.quic.listen = Some("127.0.0.1:0".parse().unwrap());
        cfg.quic.upstream = H3Upstream::Quic;
    })
    .await;
    let client = h3c::loopback_client(&over_quic.ca_pem());
    let conn = client.connect(over_quic.running().h3_addr().unwrap(), "q.spoofed.test").unwrap().await.unwrap();
    let mut h3 = h3c::session(conn).await;
    let answer = h3c::get(&mut h3, &format!("https://q.spoofed.test:{}/quic", quic.addr.port())).await;
    assert_eq!((answer.status, answer.header("x-site").as_deref()), (200, Some("h3")));
    let entries = over_quic.entries(1).await;
    assert!(noted(&over_quic, &entries[0], "dns#0"), "{}", entries[0].line);

    // A name no rule spoofs is the system's, and nothing answers a made-up one.
    let request = "GET http://nobody.test/ HTTP/1.1\r\nHost: nobody.test\r\nConnection: close\r\n\r\n";
    assert_eq!(raw_exchange(proxy.addr, "GET", request.as_bytes()).await.status, 502);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spoof_to_a_local_address_obeys_the_local_target_rule() {
    let plain = origin_raw_h1();
    let echo = echo_site().await;
    let rules = json!({"version": 1, "dns": [{"host": "*.spoofed.test", "to": "127.0.0.1"}]});
    let request = format!("GET http://www.spoofed.test:{0}/x HTTP/1.1\r\nHost: www.spoofed.test:{0}\r\nConnection: close\r\n\r\n", plain.addr.port());

    // A client from the network (every client is one under `Never`) is not taken there by a
    // spoof any more than by the address itself.
    let network = proxy_with(rules.clone(), |cfg| cfg.local_targets = LocalTargets::Never).await;
    let refused = raw_exchange(network.addr, "GET", request.as_bytes()).await;
    assert_eq!(refused.status, 403, "{}", refused.head);
    assert!(String::from_utf8_lossy(&refused.body).contains("--allow-local-targets"), "{:?}", String::from_utf8_lossy(&refused.body));
    let mut tunnel = connect_through(network.addr, &format!("tunnel.spoofed.test:{}", echo.port())).await;
    tunnel.write_all(b"\x00not read").await.unwrap();
    assert!(read_to_close(&mut tunnel).await.is_empty());
    let composed = ComposeRequest { method: "GET".into(), url: format!("http://c.spoofed.test:{}/c", plain.addr.port()), headers: Vec::new(), body: Vec::new(), proto: None };
    network.running().compose(composed, ReplayIdentity::Recorded).await.unwrap();
    let entries = network.entries(3).await;
    for entry in &entries {
        let said = entry.json["err"].as_str().or(entry.json["reason"].as_str()).unwrap_or_default();
        assert!(said.contains("local target"), "{}", entry.line);
    }
    assert!(plain.seen().is_empty(), "the site was reached: {:?}", plain.seen());

    // A client on this machine is (the default rule), by the same spoof.
    let here = proxy_with(rules, |_| {}).await;
    assert_eq!(raw_exchange(here.addr, "GET", request.as_bytes()).await.status, 200);
    assert_eq!(plain.seen().len(), 1);
}

/// A rule that is switched off, or a set of rules without one, spoofs nothing: the made-up
/// names do not resolve, and records say nothing of DNS.
#[tokio::test(flavor = "multi_thread")]
async fn a_dns_rule_that_is_off_spoofs_nothing_and_a_set_takes_effect_at_once() {
    let plain = origin_raw_h1();
    let proxy = proxy_with(json!({"version": 1, "dns": [{"on": false, "host": "*.spoofed.test", "to": "127.0.0.1"}]}), |_| {}).await;
    let request = format!("GET http://www.spoofed.test:{0}/x HTTP/1.1\r\nHost: www.spoofed.test:{0}\r\nConnection: close\r\n\r\n", plain.addr.port());
    assert_eq!(raw_exchange(proxy.addr, "GET", request.as_bytes()).await.status, 502);
    // Switched on over the control of the running proxy: the next request is spoofed.
    let mut rules = proxy.running().rules();
    rules.dns[0].on = true;
    proxy.running().set_rules(rules).unwrap();
    assert_eq!(raw_exchange(proxy.addr, "GET", request.as_bytes()).await.status, 200);
    let entries = proxy.entries(2).await;
    assert!(proxy.reader().raw(entries[0].seq).unwrap().rules.is_empty());
    assert!(noted(&proxy, &entries[1], "dns#0"), "{}", entries[1].line);
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never happened: {what}");
}

/// What the proxy learned of a site — the HTTP versions its probe was answered, the version
/// it chose for a mirrored hello — is forgotten when the `dns` rules change: under them the
/// same name may be another site. Two sites answer to one name on one port, one on each
/// loopback address; a rule sends the name to the first, then to the second.
#[tokio::test(flavor = "multi_thread")]
async fn what_was_learned_of_a_site_is_forgotten_when_the_dns_rules_change() {
    let (v4, v6) = origin_tls_pair_for(&["http/1.1"], &["shop.spoofed.test"]);
    let port = v4.addr.port();
    let roots = format!("{}{}", v4.root_pem, v6.root_pem);
    let proxy = proxy_with(json!({"version": 1, "dns": [{"on": true, "host": "shop.spoofed.test", "to": "127.0.0.1"}]}), |cfg| cfg.upstream.extra_roots_pem = Some(roots)).await;
    let get = || async {
        let tcp = connect_through(proxy.addr, &format!("shop.spoofed.test:{port}")).await;
        let mut tls = BufReader::new(tls_connect(tcp, &proxy.ca_pem(), "shop.spoofed.test", &["http/1.1"]).await.unwrap());
        tls.write_all(format!("GET /who HTTP/1.1\r\nHost: shop.spoofed.test:{port}\r\n\r\n").as_bytes()).await.unwrap();
        let res = read_response(&mut tls, "GET").await.unwrap();
        let _ = tls.shutdown().await;
        res.status
    };
    assert_eq!(get().await, 200);
    assert_eq!(get().await, 200);
    assert_eq!((v4.seen().len(), v6.seen().len()), (2, 0));
    // Probed once: the second connection had the answer.
    eventually("the probe closing", || v4.idle_handshakes() == 1).await;

    let mut rules = proxy.running().rules();
    rules.dns[0].to = "::1".to_string();
    proxy.running().set_rules(rules).unwrap();
    assert_eq!(get().await, 200);
    assert_eq!((v4.seen().len(), v6.seen().len()), (2, 1));
    // The new site was asked what it speaks: nothing learned of the old one stood in.
    eventually("the probe of the new site", || v6.idle_handshakes() == 1).await;
    assert_eq!(v4.idle_handshakes(), 1);
}
