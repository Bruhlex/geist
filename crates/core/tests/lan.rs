//! What a client that arrives over the network may be taken to. No test here binds
//! anything but 127.0.0.1: the client "from the network" is simulated by the policy that
//! treats every client as one (`LocalTargets::Never`); that the default policy asks whether
//! the peer is on loopback is a pure function, tested beside it.

mod common;

use tokio::io::{AsyncWriteExt, BufReader};
use geist_core::LocalTargets;

use common::{connect_through, origin_raw_h1, origin_tls, raw_exchange, read_response, start_proxy, tls_connect};

#[tokio::test(flavor = "multi_thread")]
async fn a_network_client_is_not_taken_to_this_machines_own_services() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|cfg| cfg.local_targets = LocalTargets::Never).await;

    // By address, and by a name that resolves to one.
    let by_name = format!("http://localhost:{}/b", origin.addr.port());
    for url in [origin.url("/a"), by_name] {
        let request = format!("GET {url} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.authority());
        let res = raw_exchange(proxy.addr, "GET", request.as_bytes()).await;
        assert_eq!(res.status, 403, "{}", res.head);
        assert!(String::from_utf8_lossy(&res.body).contains("--allow-local-targets"), "{:?}", String::from_utf8_lossy(&res.body));
    }
    assert!(origin.seen().is_empty() && origin.connections() == 0, "the site was reached: {:?}", origin.seen());
    let entries = proxy.entries(2).await;
    for entry in &entries {
        assert_eq!(entry.json["status"], 0, "{}", entry.line);
        assert!(entry.json["err"].as_str().unwrap().contains("local target"), "{}", entry.line);
    }

    // A tunnel that is not read is refused the same way, and that is its record.
    let mut tcp = connect_through(proxy.addr, &origin.authority()).await;
    tcp.write_all(b"\x00\x01 not tls, not http\r\n\r\n").await.unwrap();
    assert!(common::read_to_close(&mut tcp).await.is_empty());
    let entries = proxy.entries(3).await;
    assert_eq!(entries[2].kind, "tunnel");
    assert!(entries[2].json["reason"].as_str().unwrap().contains("local target"), "{}", entries[2].line);
    assert_eq!(origin.connections(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn nor_through_tls_and_the_probe() {
    let origin = origin_tls(&["h2", "http/1.1"]);
    let proxy = start_proxy(|cfg| {
        cfg.local_targets = LocalTargets::Never;
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
    })
    .await;
    // HTTP/1 inside TLS.
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let mut tls = BufReader::new(tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap());
    tls.write_all(format!("GET /x HTTP/1.1\r\nHost: {}\r\n\r\n", origin.authority()).as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut tls, "GET").await.unwrap().status, 403);
    // HTTP/2 inside TLS.
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::get(origin.url("/y")).body(()).unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    assert_eq!(response.await.unwrap().status(), 403);

    let entries = proxy.entries(2).await;
    assert!(entries.iter().all(|e| e.json["err"].as_str().is_some_and(|err| err.contains("local target"))), "{entries:#?}");
    // Not a single connection reached the site: no request, and no ALPN probe either.
    assert_eq!(origin.connections(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn allow_local_targets_lifts_it() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|cfg| cfg.local_targets = LocalTargets::Always).await;
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/a"), origin.authority());
    assert_eq!(raw_exchange(proxy.addr, "GET", request.as_bytes()).await.status, 200);
}
