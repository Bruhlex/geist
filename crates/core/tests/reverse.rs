//! A reverse proxy and port forwarding: listeners that send what comes to them to one
//! fixed destination, on the proxy's own paths, recorded; never to the proxy itself.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use geist_core::reverse::{Forward, Reverse};
use geist_core::rules::Rules;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use common::{noise, origin_raw_h1, origin_tls_for, raw_exchange, read_response, read_to_close, speaking_site, start_proxy, tls_connect};

fn reverse(spec: &str) -> Reverse {
    Reverse::parse(spec).unwrap()
}

/// A port nobody listens on just now (it is taken back at once: the proxy binds it).
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A rule file that resolves `name` to 127.0.0.1.
fn dns_rules(dir: &Path, name: &str) -> std::path::PathBuf {
    let path = dir.join("rules.json");
    std::fs::write(&path, json!({"version": 1, "dns": [{"host": name, "to": "127.0.0.1"}]}).to_string()).unwrap();
    path
}

/// The names (DNS and IP) of the certificate a TLS client was shown.
fn names_of(certificate: &[u8]) -> Vec<String> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(certificate).unwrap();
    let mut names = Vec::new();
    if let Ok(Some(alt)) = cert.subject_alternative_name() {
        for name in &alt.value.general_names {
            match name {
                GeneralName::DNSName(dns) => names.push(dns.to_string()),
                GeneralName::IPAddress(ip) if ip.len() == 4 => names.push(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string()),
                _ => {}
            }
        }
    }
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reverse_proxy_sends_to_its_target_with_the_right_host() {
    let site = origin_raw_h1();
    let proxy = start_proxy(|cfg| {
        cfg.reverse = vec![reverse(&format!("127.0.0.1:0=http://{}", site.authority())), reverse(&format!("127.0.0.1:0=http://{},keep-host", site.authority()))];
    })
    .await;
    let [plain, keeping] = proxy.running().reverse_addrs()[..] else { panic!("two reverse listeners") };
    assert!(plain.port() != 0 && keeping.port() != 0);

    // A client that does not know there is a proxy: a path, and its own idea of the host.
    let asked = format!("GET /a?b=1 HTTP/1.1\r\nHost: {plain}\r\nX-One: 1\r\n\r\n");
    assert_eq!(raw_exchange(plain, "GET", asked.as_bytes()).await.status, 200);
    // An absolute URL names another site: the request goes to the target all the same.
    assert_eq!(raw_exchange(plain, "GET", b"GET http://elsewhere.example/b HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n").await.status, 200);
    // With keep-host the client's Host goes along.
    assert_eq!(raw_exchange(keeping, "GET", b"GET /c HTTP/1.1\r\nHost: shop.test\r\n\r\n").await.status, 200);
    // A CONNECT is no request for a reverse proxy.
    let refused = raw_exchange(plain, "CONNECT", b"CONNECT elsewhere.example:443 HTTP/1.1\r\nHost: elsewhere.example:443\r\n\r\n").await;
    assert_eq!(refused.status, 400);

    let seen = site.seen();
    assert_eq!(seen.len(), 3, "{seen:#?}");
    assert_eq!((seen[0].target.as_str(), seen[1].target.as_str(), seen[2].target.as_str()), ("/a?b=1", "/b", "/c"));
    // The target's Host, where the client's stood; the rest as the client sent it.
    assert_eq!(seen[0].lines(), [format!("Host: {}", site.authority()), "X-One: 1".to_string()]);
    assert_eq!(seen[1].header("host"), Some(site.authority().as_bytes()));
    assert_eq!(seen[2].header("host"), Some(&b"shop.test"[..]));

    let entries = proxy.entries(4).await;
    assert_eq!(entries[0].json["url"], site.url("/a?b=1").as_str());
    assert_eq!(entries[1].json["url"], site.url("/b").as_str());
    assert_eq!(entries[0].json["host"], "127.0.0.1");
    let reader = proxy.reader();
    let raw = reader.raw(1).unwrap();
    // The client's head as it came, the head as it left beside it, and why.
    assert_eq!(geist_core::http1::header(&raw.req_headers, "host"), Some(plain.to_string().as_bytes()));
    let sent = raw.sent.expect("the head as it left");
    assert_eq!(geist_core::http1::header(&sent.headers, "host"), Some(site.authority().as_bytes()));
    assert!(raw.notes.iter().any(|note| note.starts_with(&format!("reverse proxy {plain} → http://{}", site.authority()))), "{:?}", raw.notes);
    // keep-host: the head left as it came.
    let kept = reader.raw(3).unwrap();
    assert!(kept.sent.is_none() && kept.notes.iter().any(|note| note.contains("keep-host")), "{kept:?}");
    // The connection says how it came.
    let conn: serde_json::Value = serde_json::from_str(&reader.connection_json(raw.conn.unwrap()).unwrap()).unwrap();
    assert_eq!((conn["via"].as_str(), conn["target"].as_str()), (Some("reverse"), Some(site.authority().as_str())), "{conn}");
    assert!(entries[3].json["err"].as_str().unwrap().contains("not a path"), "{}", entries[3].line);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tls_reverse_proxy_shows_a_leaf_for_its_name() {
    let site = origin_tls_for(&["h2", "http/1.1"], &["api.shop.test"]);
    let tmp = tempfile::tempdir().unwrap();
    let rules = dns_rules(tmp.path(), "api.shop.test");
    let target = format!("https://api.shop.test:{}", site.addr.port());
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(site.root_pem.clone());
        cfg.rules = Some(rules.clone());
        cfg.reverse = vec![reverse(&format!("127.0.0.1:0={target}")), reverse(&format!("127.0.0.1:0={target},name=localhost"))];
    })
    .await;
    let [named, local] = proxy.running().reverse_addrs()[..] else { panic!("two reverse listeners") };
    let ca = proxy.ca_pem();

    // A client that trusts the proxy's CA and reaches the target's name here: the leaf is for
    // that name (and for the listener's address).
    let mut client = BufReader::new(tls_connect(TcpStream::connect(named).await.unwrap(), &ca, "api.shop.test", &["http/1.1"]).await.expect("the leaf is good for the target's name"));
    let leaf = client.get_ref().get_ref().1.peer_certificates().unwrap()[0].to_vec();
    assert_eq!(names_of(&leaf), ["api.shop.test", "127.0.0.1"]);
    client.write_all(format!("GET /x HTTP/1.1\r\nHost: {named}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut client, "GET").await.unwrap().status, 200);
    tls_connect(TcpStream::connect(named).await.unwrap(), &ca, "127.0.0.1", &["http/1.1"]).await.expect("and for the listener's address");
    assert!(tls_connect(TcpStream::connect(named).await.unwrap(), &ca, "other.test", &["http/1.1"]).await.is_err(), "a leaf for any name");
    // With a name given, the leaf is for that name.
    tls_connect(TcpStream::connect(local).await.unwrap(), &ca, "localhost", &["http/1.1"]).await.expect("the leaf is good for the name given");
    assert!(tls_connect(TcpStream::connect(local).await.unwrap(), &ca, "api.shop.test", &["http/1.1"]).await.is_err());

    // A client that names no server in its hello (it checks the address): its hello is not
    // shown to the site without a name; what stands in for it says why.
    let mut nameless = BufReader::new(common::tls_connect_without_sni(TcpStream::connect(named).await.unwrap(), &ca, "127.0.0.1", &["http/1.1"]).await.unwrap());
    nameless.write_all(format!("GET /nameless HTTP/1.1\r\nHost: {named}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut nameless, "GET").await.unwrap().status, 200);
    drop(nameless);

    // HTTP/2 from a client that knows nothing of a proxy: to the target, as the target.
    let store = wreq::tls::trust::CertStore::builder().add_stack_pem_certs(ca.as_bytes()).build().unwrap();
    let h2 = wreq::Client::builder().tls_cert_store(store).resolve("api.shop.test", named).no_proxy().http2_only().timeout(Duration::from_secs(20)).build().unwrap();
    let res = h2.get(format!("https://api.shop.test:{}/h2?y=2", named.port())).send().await.unwrap();
    assert_eq!((res.status().as_u16(), res.version()), (200, wreq::Version::HTTP_2));
    assert_eq!(res.bytes().await.unwrap(), &b"ok"[..]);
    drop(h2);

    let seen = site.seen();
    let targets: Vec<&str> = seen.iter().map(|seen| seen.target.as_str()).collect();
    assert_eq!(targets, ["/x", "/nameless", "/h2?y=2"]);
    assert_eq!(seen[0].header("host"), Some(format!("api.shop.test:{}", site.addr.port()).as_bytes()));
    assert_eq!(seen[2].version, "HTTP/2.0");
    // The three exchanges, and the two handshakes that failed (each a `tunnel` line).
    let entries: Vec<_> = proxy.entries(5).await.into_iter().filter(|entry| entry.kind == "http").collect();
    let urls: Vec<&str> = entries.iter().map(|entry| entry.json["url"].as_str().unwrap()).collect();
    assert_eq!(urls, [format!("{target}/x"), format!("{target}/nameless"), format!("{target}/h2?y=2")]);
    assert_eq!(entries[2].json["proto"], "HTTP/2.0");
    // Over TLS the client's hello is there to mirror, or what stands in for it is said.
    let reader = proxy.reader();
    let nameless = reader.raw(entries[1].seq).unwrap();
    let conn: serde_json::Value = serde_json::from_str(&reader.connection_json(nameless.conn.unwrap()).unwrap()).unwrap();
    assert!(conn["identity"]["why"].as_str().unwrap().contains("without naming a server"), "{conn}");
    for seq in [entries[0].seq, entries[1].seq, entries[2].seq] {
        let raw = reader.raw(seq).unwrap();
        assert!(raw.identity.is_some(), "{raw:?}");
        let conn: serde_json::Value = serde_json::from_str(&reader.connection_json(raw.conn.unwrap()).unwrap()).unwrap();
        assert_eq!(conn["via"], "reverse", "{conn}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reverse_proxy_to_itself_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (http, socks, own) = (free_port(), free_port(), free_port());
    let start = |configure: Box<dyn FnOnce(&mut geist_core::Config) + Send>| {
        let dir = tmp.path().join(format!("run-{}", free_port()));
        async move {
            let mut cfg = common::test_config(&dir);
            cfg.listen = format!("127.0.0.1:{http}").parse().unwrap();
            cfg.socks = Some(format!("127.0.0.1:{socks}").parse().unwrap());
            configure(&mut cfg);
            let session = cfg.session_dir.clone();
            (geist_core::Proxy::start(cfg).await, session)
        }
    };
    let rules = dns_rules(tmp.path(), "loop.test");
    for (what, configure) in [
        // Its own listener, by address.
        ("its own reverse port", Box::new(move |cfg: &mut geist_core::Config| cfg.reverse = vec![reverse(&format!("127.0.0.1:{own}=http://127.0.0.1:{own}"))]) as Box<dyn FnOnce(&mut geist_core::Config) + Send>),
        // The HTTP port, by the name of this machine.
        ("its HTTP port by localhost", Box::new(move |cfg| cfg.reverse = vec![reverse(&format!("127.0.0.1:0=http://localhost:{http}"))])),
        // The SOCKS port, forwarded to.
        ("its SOCKS port", Box::new(move |cfg| cfg.forward = vec![Forward::parse(&format!("127.0.0.1:0=127.0.0.1:{socks}")).unwrap()])),
        // A name a DNS rule resolves to this machine.
        ("its HTTP port by a name a rule resolves here", Box::new(move |cfg| {
            cfg.rules = Some(rules);
            cfg.reverse = vec![reverse(&format!("127.0.0.1:0=https://loop.test:{http}"))];
        })),
    ] {
        let (started, session) = start(configure).await;
        let refused = started.err().unwrap_or_else(|| panic!("{what}: started"));
        assert!(refused.to_string().contains("the proxy itself"), "{what}: {refused}");
        assert!(!session.exists(), "{what}: a refused start left a session behind");
    }

    // A target that is elsewhere at start (a rule sends its name to a documentation
    // address, nothing is asked of a resolver) and becomes the proxy itself by a rule set
    // while it runs: the next connection is closed unanswered, recorded, and goes nowhere.
    let port = free_port();
    let elsewhere = tmp.path().join("elsewhere.json");
    std::fs::write(&elsewhere, json!({"version": 1, "dns": [{"host": "later.test", "to": "192.0.2.1"}]}).to_string()).unwrap();
    let proxy = start_proxy(|cfg| {
        cfg.listen = format!("127.0.0.1:{port}").parse().unwrap();
        cfg.rules = Some(elsewhere.clone());
        cfg.reverse = vec![reverse(&format!("127.0.0.1:0=http://later.test:{port}"))];
    })
    .await;
    let [listener] = proxy.running().reverse_addrs()[..] else { panic!("one reverse listener") };
    proxy.running().set_rules(Rules::from_json(&json!({"version": 1, "dns": [{"host": "later.test", "to": "127.0.0.1"}]})).unwrap()).unwrap();
    let mut tcp = TcpStream::connect(listener).await.unwrap();
    let _ = tcp.write_all(b"GET /x HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(read_to_close(&mut tcp).await.is_empty(), "the client was answered");
    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["host"].as_str()), (Some("tunnel"), Some(format!("later.test:{port}").as_str())), "{line}");
    assert!(line["reason"].as_str().unwrap().contains("the proxy itself"), "{line}");
}

/// A site that sends back whatever it receives, and closes when its client does.
async fn echo_site() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = tcp.into_split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forward_copies_bytes_both_ways_and_records_a_tunnel() {
    let echo = echo_site().await;
    let greeting = speaking_site(b"220 hello\r\n").await;
    let proxy = start_proxy(|cfg| {
        cfg.forward = vec![Forward::parse(&format!("127.0.0.1:0={echo}")).unwrap(), Forward::parse(&format!("127.0.0.1:0={}", greeting.addr)).unwrap()];
    })
    .await;
    let [to_echo, to_greeting] = proxy.running().forward_addrs()[..] else { panic!("two forwards") };

    // A megabyte up, the same megabyte down, byte for byte, as it comes.
    let payload = Arc::new(noise(1 << 20));
    let tcp = TcpStream::connect(to_echo).await.unwrap();
    let (mut read, mut write) = tcp.into_split();
    let up = payload.clone();
    let sending = tokio::spawn(async move {
        write.write_all(&up).await.unwrap();
        write.shutdown().await.unwrap();
    });
    let back = read_to_close(&mut read).await;
    sending.await.unwrap();
    assert!(back == *payload, "{} bytes came back, not the {} sent", back.len(), payload.len());

    // A server that speaks first is heard: nothing waits for the client.
    let mut tcp = TcpStream::connect(to_greeting).await.unwrap();
    let mut banner = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut banner)).await.expect("the banner never came").unwrap();
    assert_eq!(&banner, b"220 hello\r\n");
    tcp.write_all(b"HELO x\r\n\r\n").await.unwrap();
    let answer = read_to_close(&mut tcp).await;
    assert!(answer.starts_with(b"HTTP/1.1 200 OK"));
    // A tunnel ends when both sides have.
    drop(tcp);

    let entries = proxy.entries(2).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["host"].as_str()), (Some("tunnel"), Some(echo.to_string().as_str())), "{line}");
    assert!(line["reason"].as_str().unwrap().starts_with(&format!("forward {to_echo}")), "{line}");
    assert_eq!((line["up_bytes"].as_u64(), line["down_bytes"].as_u64()), (Some(1 << 20), Some(1 << 20)), "{line}");
    let second = &entries[1].json;
    assert_eq!((second["up_bytes"].as_u64(), second["down_bytes"].as_u64()), (Some(10), Some(11 + answer.len() as u64)), "{second}");
    // Its connection says how it came, and that it was not read.
    let conn: serde_json::Value = serde_json::from_str(&proxy.reader().connection_json(line["conn"].as_u64().unwrap()).unwrap()).unwrap();
    assert_eq!((conn["via"].as_str(), conn["target"].as_str(), conn["intercepted"].as_bool()), (Some("forward"), Some(echo.to_string().as_str()), Some(false)), "{conn}");
}
