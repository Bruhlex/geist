//! `--allow` at the accept path of every listener. A test cannot connect from an address
//! that is not this machine's without binding one on the network, so the proxy is told to
//! take a loopback client for one that is not (`Shared::seen_as`, compiled only into the
//! tests): what happens after the decision is the real accept path.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::access::Cidr;
use crate::reverse::{Forward, Reverse};
use crate::upstream::UpstreamConfig;
use crate::{Config, Control, Limits, LocalTargets, Probe, Proxy, QuicConfig};

fn config(dir: &Path) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        socks: Some("127.0.0.1:0".parse().unwrap()),
        ca_dir: dir.join("ca"),
        session_dir: dir.join("session"),
        upstream: UpstreamConfig { connect_timeout: Duration::from_secs(5), ..UpstreamConfig::default() },
        passthrough: Vec::new(),
        focus: Vec::new(),
        probe: Probe::Rustls,
        control: Control::At(dir.join("c.sock")),
        limits: Limits::default(),
        local_targets: LocalTargets::default(),
        api: None,
        bridge: None,
        rules: None,
        breakpoint_timeout: None,
        wireguard: None,
        quic: QuicConfig::default(),
        auto_save: Default::default(),
        mirror: None,
        reverse: Vec::new(),
        forward: Vec::new(),
        allow: Vec::new(),
    }
}

/// A site that answers every request `200 ok` and counts the connections it gets.
async fn site() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    seen.extend_from_slice(&buf[..n]);
                    if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                        return;
                    }
                }
            });
        }
    });
    (addr, connections)
}

/// Everything that comes back to a client that connects to `addr` and says `hello`, until
/// the connection ends. A connection that neither answers nor ends fails the test.
async fn what_comes_back(addr: SocketAddr, hello: &[u8]) -> Vec<u8> {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    // Closed already, perhaps: then nothing was taken.
    let _ = tcp.write_all(hello).await;
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match tcp.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .expect("the connection was neither answered nor closed");
    got
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_not_allowed_learns_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (site, connections) = site().await;
    let mut cfg = config(tmp.path());
    cfg.allow = vec![Cidr::parse("192.0.2.0/24").unwrap()];
    cfg.reverse = vec![Reverse::parse(&format!("127.0.0.1:0=http://{site}")).unwrap()];
    cfg.forward = vec![Forward::parse(&format!("127.0.0.1:0={site}")).unwrap()];
    let control = tmp.path().join("c.sock");
    let running = Proxy::start(cfg).await.unwrap();
    let shared = running.shared.clone();
    let (http, socks) = (running.http_addr(), running.socks_addr().unwrap());
    let (reverse, forward) = (running.reverse_addrs()[0], running.forward_addrs()[0]);
    let request = format!("GET http://{site}/x HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n");
    // The first bytes of a TLS ClientHello: what is behind them does not matter, nothing is read.
    let tls = [0x16, 0x03, 0x01, 0x00, 0xf4, 0x01, 0x00, 0x00, 0xf0, 0x03, 0x03];

    // A client from the network, in no range of the list: every listener closes on it.
    *shared.seen_as.lock().unwrap() = Some(ip("198.51.100.7"));
    for (what, addr, hello) in [
        ("an HTTP request on the proxy port", http, request.as_bytes()),
        ("a CONNECT on the proxy port", http, &b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"[..]),
        ("a SOCKS5 greeting", socks, &[5, 1, 0][..]),
        ("TLS to a reverse proxy", reverse, &tls[..]),
        ("HTTP to a reverse proxy", reverse, &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..]),
        ("bytes to a port forward", forward, &b"hello"[..]),
    ] {
        assert_eq!(what_comes_back(addr, hello).await, b"", "{what}: the client was answered");
    }
    // Counted, per address, in `status`; nothing reached a site, nothing was recorded.
    let asked = control.clone();
    let status = tokio::task::spawn_blocking(move || crate::control::request(&asked, "status")).await.unwrap().unwrap();
    assert_eq!(status["refused"], serde_json::json!({"198.51.100.7": 6}), "{status}");
    assert_eq!((status["refused_others"].as_u64(), status["allow"].clone()), (Some(0), serde_json::json!(["192.0.2.0/24"])), "{status}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(connections.load(Ordering::SeqCst), 0, "a refused client reached the site");
    let session = running.session().dir().to_path_buf();
    assert_eq!(std::fs::read_to_string(session.join("index.jsonl")).unwrap(), "", "a refused client was recorded");
    assert_eq!(std::fs::read_dir(session.join("raw/conn")).unwrap().count(), 0);

    // One in a range of the list is served, as is one on this machine, at every listener.
    for client in [Some(ip("192.0.2.9")), Some(ip("::ffff:192.0.2.10")), None] {
        *shared.seen_as.lock().unwrap() = client;
        let answer = what_comes_back(http, request.as_bytes()).await;
        assert!(answer.starts_with(b"HTTP/1.1 200 OK"), "{client:?}: {}", String::from_utf8_lossy(&answer));
        let answer = what_comes_back(reverse, b"GET /r HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        assert!(answer.starts_with(b"HTTP/1.1 200 OK"), "{client:?}: {}", String::from_utf8_lossy(&answer));
    }
    assert_eq!(connections.load(Ordering::SeqCst), 6);
    running.stop().await;
}

/// A reverse proxy whose target is on this machine reaches that target for a client from
/// the network — the operator chose it — and only it: a request a Map Remote rule sends
/// elsewhere on this machine is judged as every network client's is, and refused. A client
/// on this machine is taken there, as ever.
#[tokio::test(flavor = "multi_thread")]
async fn a_reverse_proxy_reaches_its_own_local_target_and_no_other() {
    let tmp = tempfile::tempdir().unwrap();
    let (target, _) = site().await;
    let (other, others) = site().await;
    let mut cfg = config(tmp.path());
    cfg.reverse = vec![Reverse::parse(&format!("127.0.0.1:0=http://{target}")).unwrap()];
    let rules = tmp.path().join("rules.json");
    std::fs::write(&rules, serde_json::json!({"version": 1, "map_remote": [{"match": {"path": "/elsewhere"}, "to": format!("http://{other}")}]}).to_string()).unwrap();
    cfg.rules = Some(rules);
    let running = Proxy::start(cfg).await.unwrap();
    let shared = running.shared.clone();
    let reverse = running.reverse_addrs()[0];
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");

    *shared.seen_as.lock().unwrap() = Some(ip("192.0.2.9"));
    let answer = what_comes_back(reverse, get("/r").as_bytes()).await;
    assert!(answer.starts_with(b"HTTP/1.1 200 OK"), "its own target: {}", String::from_utf8_lossy(&answer));
    let answer = what_comes_back(reverse, get("/elsewhere").as_bytes()).await;
    assert!(!answer.starts_with(b"HTTP/1.1 200"), "a rule took a client from the network to another service of this machine: {}", String::from_utf8_lossy(&answer));
    assert_eq!(others.load(Ordering::SeqCst), 0, "the other service was reached");

    *shared.seen_as.lock().unwrap() = None;
    let answer = what_comes_back(reverse, get("/elsewhere").as_bytes()).await;
    assert!(answer.starts_with(b"HTTP/1.1 200 OK"), "a client on this machine: {}", String::from_utf8_lossy(&answer));
    assert_eq!(others.load(Ordering::SeqCst), 1);
    running.stop().await;
}
