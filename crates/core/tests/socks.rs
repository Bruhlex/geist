//! The SOCKS5 port: the same interception as after an HTTP `CONNECT`.

mod common;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use common::{origin_tls, start_proxy};

async fn socks_proxy(origin: &common::TlsOrigin) -> (common::TestProxy, std::net::SocketAddr) {
    let proxy = start_proxy(|cfg| {
        cfg.socks = Some("127.0.0.1:0".parse().unwrap());
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
    })
    .await;
    let socks = proxy.running().socks_addr().unwrap();
    (proxy, socks)
}

#[tokio::test(flavor = "multi_thread")]
async fn socks5_domain_connect_is_intercepted_like_http_connect() {
    let origin = origin_tls(&["h2", "http/1.1"]);
    let (proxy, socks) = socks_proxy(&origin).await;

    // `socks5h`: the name goes to the proxy unresolved. `localhost` is in the origin's
    // certificate.
    let client = common::proxied_client(&format!("socks5h://{socks}"), &proxy.ca_pem(), false);
    let url = format!("https://localhost:{}/via-socks", origin.addr.port());
    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.bytes().await.unwrap(), &b"ok"[..]);

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["status"].as_u64()), (Some("http"), Some(200)), "{line}");
    assert_eq!(line["url"], url.as_str());
    assert_eq!(line["host"], "localhost");
    assert_eq!(origin.seen()[0].target, "/via-socks");
}

#[tokio::test(flavor = "multi_thread")]
async fn socks5_ip_connect_with_http2_is_intercepted() {
    let origin = origin_tls(&["h2"]);
    let (proxy, socks) = socks_proxy(&origin).await;
    let client = common::proxied_client(&format!("socks5://{socks}"), &proxy.ca_pem(), true);
    let res = client.get(origin.url("/ip")).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["proto"], "HTTP/2.0");
    assert_eq!(entries[0].json["url"], origin.url("/ip").as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn socks4_or_bind_is_refused_with_an_error_reply() {
    let origin = origin_tls(&["http/1.1"]);
    let (proxy, socks) = socks_proxy(&origin).await;

    // SOCKS4: closed without a word.
    let mut tcp = TcpStream::connect(socks).await.unwrap();
    tcp.write_all(&[4, 1, 0, 80, 127, 0, 0, 1, 0]).await.unwrap();
    assert!(common::read_to_close(&mut tcp).await.is_empty());

    // BIND: "command not supported".
    let mut tcp = TcpStream::connect(socks).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut choice = [0u8; 2];
    tcp.read_exact(&mut choice).await.unwrap();
    assert_eq!(choice, [5, 0]);
    tcp.write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80]).await.unwrap();
    let reply = common::read_to_close(&mut tcp).await;
    assert_eq!(reply, [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);

    // And the port still serves.
    let client = common::proxied_client(&format!("socks5://{socks}"), &proxy.ca_pem(), false);
    assert_eq!(client.get(origin.url("/")).send().await.unwrap().status().as_u16(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_required_methods_only_is_refused() {
    let origin = origin_tls(&["http/1.1"]);
    let (_proxy, socks) = socks_proxy(&origin).await;
    let mut tcp = TcpStream::connect(socks).await.unwrap();
    // Only "username/password" on offer.
    tcp.write_all(&[5, 1, 2]).await.unwrap();
    assert_eq!(common::read_to_close(&mut tcp).await, [5, 0xff]);
}

/// A protocol in which the server speaks first (SMTP, IMAP, POP3, FTP), asked for by
/// address: the greeting reaches the client within two seconds, not after the proxy's
/// patience with a silent client has run out. The tunnel's line says why it was not read.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_speaks_first_is_heard_at_once_through_socks_by_address() {
    let site = common::speaking_site(b"220 ready ESMTP\r\n").await;
    let proxy = start_proxy(|cfg| cfg.socks = Some("127.0.0.1:0".parse().unwrap())).await;
    let mut tcp = common::socks_by_address(proxy.running().socks_addr().unwrap(), site.addr).await;
    let began = std::time::Instant::now();
    let mut greeting = [0u8; 17];
    tokio::time::timeout(std::time::Duration::from_secs(10), tcp.read_exact(&mut greeting)).await.expect("no greeting within 10 s").unwrap();
    assert!(began.elapsed() < std::time::Duration::from_secs(2), "the greeting came after {:?}", began.elapsed());
    assert_eq!(&greeting, b"220 ready ESMTP\r\n");
    tcp.write_all(b"QUIT\r\n").await.unwrap();
    site.until(1, |got| got[0] == b"QUIT\r\n").await;
    drop(tcp);

    let line = &proxy.entries(1).await[0].json;
    assert_eq!((line["kind"].as_str(), line["host"].as_str()), (Some("tunnel"), Some(site.addr.to_string().as_str())), "{line}");
    assert!(line["reason"].as_str().unwrap().contains("server spoke first"), "{line}");
    assert_eq!((line["up_bytes"].as_u64(), line["down_bytes"].as_u64()), (Some(6), Some(17)), "{line}");
}

/// A client that speaks at once has its site dialled once, by whatever serves it. One that
/// is silent for longer than the short wait has the site dialled early: when it then turns
/// out to be read (plain HTTP here), that early connection is closed without a byte; when
/// it is passed through unread, it is the tunnel.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_connection_to_the_site_carries_nothing_it_should_not() {
    let site = common::speaking_site(b"").await;
    let proxy = start_proxy(|cfg| cfg.socks = Some("127.0.0.1:0".parse().unwrap())).await;
    let socks = proxy.running().socks_addr().unwrap();
    let get = format!("GET /x HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", site.addr);

    let mut quick = common::socks_by_address(socks, site.addr).await;
    quick.write_all(get.as_bytes()).await.unwrap();
    assert!(common::read_to_close(&mut quick).await.starts_with(b"HTTP/1.1 200 "));
    let got = site.until(1, |got| got[0].starts_with(b"GET /x ")).await;
    assert_eq!(got.len(), 1, "a client that spoke at once had its site dialled twice");

    let mut slow = common::socks_by_address(socks, site.addr).await;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    slow.write_all(get.as_bytes()).await.unwrap();
    assert!(common::read_to_close(&mut slow).await.starts_with(b"HTTP/1.1 200 "));
    let got = site.until(3, |got| got[2].starts_with(b"GET /x ")).await;
    assert_eq!(got[1], b"", "the early connection, which was not needed, carried bytes");

    let mut unread = common::socks_by_address(socks, site.addr).await;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    unread.write_all(b"\0hello").await.unwrap();
    let got = site.until(4, |got| got[3] == b"\0hello").await;
    assert_eq!(got.len(), 4, "a tunnel that was dialled early was dialled again");
}
