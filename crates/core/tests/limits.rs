//! What a client may take of the proxy's time: idle and head timeouts, handshake timeouts,
//! the cap on connections and on HTTP/2 streams. Each with a shortened value.

mod common;

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use common::{connect_through, origin_raw_h1, origin_tls, read_response, start_proxy, tls_connect};

const SHORT: Duration = Duration::from_millis(300);

/// Everything the proxy sends until it closes, and how long that took. Panics when the
/// proxy keeps the connection for five seconds.
async fn until_closed<R: tokio::io::AsyncRead + Unpin>(io: &mut R) -> (Vec<u8>, Duration) {
    let start = Instant::now();
    let mut all = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf)).await.expect("the proxy kept the connection open") {
            Ok(0) | Err(_) => return (all, start.elapsed()),
            Ok(n) => all.extend_from_slice(&buf[..n]),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_connection_is_closed() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|cfg| cfg.limits.idle = SHORT).await;

    // Never says anything.
    let mut silent = TcpStream::connect(proxy.addr).await.unwrap();
    let (said, took) = until_closed(&mut silent).await;
    assert!(said.is_empty() && took >= SHORT, "{said:?} after {took:?}");

    // Says nothing more after a request that was answered.
    let mut io = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    io.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/a"), origin.authority()).as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut io, "GET").await.unwrap().status, 200);
    let (said, _) = until_closed(&mut io).await;
    assert!(said.is_empty(), "{said:?}");
    // Neither is an exchange: only the request that was made is on record.
    assert_eq!(proxy.entries(1).await[0].json["status"], 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_head_that_never_ends_gets_408_and_is_recorded() {
    let proxy = start_proxy(|cfg| cfg.limits.head = SHORT).await;
    let mut io = TcpStream::connect(proxy.addr).await.unwrap();
    io.write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: exam").await.unwrap();
    let (said, _) = until_closed(&mut io).await;
    assert!(said.starts_with(b"HTTP/1.1 408 Request Timeout\r\n"), "{}", String::from_utf8_lossy(&said));
    let entries = proxy.entries(1).await;
    assert!(entries[0].json["err"].as_str().unwrap().contains("request head"), "{}", entries[0].line);
    assert_eq!(std::fs::read(proxy.session_dir().join("raw/000001.reqhead")).unwrap(), b"GET http://example.test/ HTTP/1.1\r\nHost: exam");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_socks_handshake_that_never_ends_is_closed() {
    let proxy = start_proxy(|cfg| {
        cfg.socks = Some("127.0.0.1:0".parse().unwrap());
        cfg.limits.handshake = SHORT;
    })
    .await;
    let mut io = TcpStream::connect(proxy.running().socks_addr().unwrap()).await.unwrap();
    io.write_all(&[5]).await.unwrap();
    let (said, took) = until_closed(&mut io).await;
    assert!(said.is_empty() && took >= SHORT, "{said:?} after {took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upgrade_the_site_never_answers_is_a_502_in_time() {
    // A site that accepts and says nothing.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = listener.accept().await {
            held.push(tcp);
        }
    });
    let proxy = start_proxy(|cfg| cfg.limits.handshake = SHORT).await;
    let mut io = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    io.write_all(format!("GET http://{site}/ws HTTP/1.1\r\nHost: {site}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").as_bytes()).await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(5), read_response(&mut io, "GET")).await.expect("no answer in 5 s").unwrap();
    assert_eq!(res.status, 502, "{}", res.head);
    let entries = proxy.entries(1).await;
    assert!(entries[0].json["err"].as_str().unwrap().contains("did not answer"), "{}", entries[0].line);
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_beyond_the_cap_wait_their_turn() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|cfg| cfg.limits.max_connections = 2).await;
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/a"), origin.authority());

    // Two connections that are being served (and sit idle).
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut io = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
        io.write_all(request.as_bytes()).await.unwrap();
        assert_eq!(read_response(&mut io, "GET").await.unwrap().status, 200);
        held.push(io);
    }
    // The third is accepted by the kernel and not served.
    let mut third = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    third.write_all(request.as_bytes()).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(500), read_response(&mut third, "GET")).await.is_err(), "served beyond the cap");
    assert_eq!(origin.seen().len(), 2);
    // Until one of the two ends.
    held.pop();
    let res = tokio::time::timeout(Duration::from_secs(5), read_response(&mut third, "GET")).await.expect("never served").unwrap();
    assert_eq!(res.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_streams_are_capped() {
    let origin = origin_tls(&["h2"]);
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.limits.max_h2_streams = 2;
    })
    .await;
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    let (send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    // The cap is what the proxy announces in its SETTINGS.
    for _ in 0..200 {
        if send.current_max_send_streams() == 2 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the proxy allows {} concurrent streams, not 2", send.current_max_send_streams());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_preface_that_never_comes_ends_the_connection() {
    let origin = origin_tls(&["h2"]);
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.limits.handshake = SHORT;
    })
    .await;
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    // TLS with h2 agreed, and then not a byte of HTTP/2.
    let mut tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    let start = Instant::now();
    let mut all = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut all)).await.expect("the proxy kept the connection open");
    assert!(start.elapsed() >= SHORT);
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// One HTTP/2 frame as it goes on the wire.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A header block of literals without indexing.
fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        out.push(0x00);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
    }
    out
}

/// The frames in `bytes`, as `(type, flags, stream, payload)`.
fn frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut frames = Vec::new();
    while bytes.len() >= 9 {
        let length = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize;
        let stream = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        frames.push((bytes[3], bytes[4], stream, bytes[9..9 + length].to_vec()));
        bytes = &bytes[9 + length..];
    }
    assert!(bytes.is_empty(), "the proxy closed in the middle of a frame");
    frames
}

/// `(last stream, error code)` of the GOAWAY the proxy must have sent last.
fn goodbye(said: &[u8]) -> (u32, u32) {
    let frames = frames(said);
    let Some((7, _, 0, payload)) = frames.last() else { panic!("the proxy did not end with GOAWAY: {frames:?}") };
    (u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]), u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]))
}

/// A TLS connection through the proxy on which HTTP/2 was agreed and the client has said
/// its preface and its SETTINGS.
async fn http2_begun(proxy: &common::TestProxy, authority: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = connect_through(proxy.addr, authority).await;
    let mut tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    tls.write_all(PREFACE).await.unwrap();
    tls.write_all(&frame(4, 0, 0, &[])).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

fn get_frame(stream: u32, authority: &str, path: &str) -> Vec<u8> {
    // END_STREAM | END_HEADERS
    frame(1, 0x5, stream, &block(&[(":method", "GET"), (":scheme", "https"), (":authority", authority), (":path", path)]))
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_http2_connection_is_closed_with_goaway() {
    let origin = origin_tls(&["h2"]);
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.limits.idle = SHORT;
    })
    .await;

    // Says its preface and never asks for anything.
    let mut tls = http2_begun(&proxy, &origin.authority()).await;
    let (said, took) = until_closed(&mut tls).await;
    assert!(took >= SHORT, "closed after {took:?}");
    // No error: the client may come again.
    assert_eq!(goodbye(&said), (0, 0));

    // Says nothing more after a request that was answered.
    let mut tls = http2_begun(&proxy, &origin.authority()).await;
    tls.write_all(&get_frame(1, &origin.authority(), "/a")).await.unwrap();
    let asked = Instant::now();
    let (said, _) = until_closed(&mut tls).await;
    assert!(asked.elapsed() >= SHORT);
    let all = frames(&said);
    // The response came, whole, and then the goodbye.
    assert!(all.iter().any(|(kind, _, stream, payload)| *kind == 0 && *stream == 1 && payload == b"ok"), "{all:?}");
    assert_eq!(goodbye(&said), (1, 0));
    // The connection's end is on record, the goodbye among its frames.
    assert_eq!(proxy.entries(1).await[0].json["status"], 200);
    let events = proxy.reader().connection_events(2).unwrap();
    assert!(events.iter().any(|e| e["type"] == "GOAWAY" && e["dir"] == "out" && e["error_code"] == 0), "{events:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_connection_with_a_request_in_flight_is_not_idle() {
    // A site that takes four times the idle time to answer.
    let (config, root_pem) = common::test_server_config(&["h2"]);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let Ok(mut connection) = h2::server::handshake(tls).await else { return };
                while let Some(Ok((_request, mut respond))) = connection.accept().await {
                    tokio::spawn(async move {
                        tokio::time::sleep(SHORT * 4).await;
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut body) = respond.send_response(response, false) {
                            let _ = body.send_data(bytes::Bytes::from_static(b"late"), true);
                        }
                    });
                }
            });
        }
    });
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(root_pem.clone());
        cfg.limits.idle = SHORT;
        cfg.limits.head = SHORT;
    })
    .await;

    let mut tls = http2_begun(&proxy, &site.to_string()).await;
    tls.write_all(&get_frame(1, &site.to_string(), "/late")).await.unwrap();
    let asked = Instant::now();
    let (said, _) = until_closed(&mut tls).await;
    let all = frames(&said);
    assert!(all.iter().any(|(kind, _, stream, payload)| *kind == 0 && *stream == 1 && payload == b"late"), "no answer before the goodbye: {all:?}");
    // Idle only once the answer was through.
    assert!(asked.elapsed() >= SHORT * 5, "closed after {:?}", asked.elapsed());
    assert_eq!(goodbye(&said), (1, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_header_block_that_never_ends_ends_the_connection() {
    let origin = origin_tls(&["h2"]);
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.limits.head = SHORT;
    })
    .await;
    let fields = block(&[(":method", "GET"), (":scheme", "https"), (":authority", "example.test"), (":path", "/")]);

    // HEADERS without END_HEADERS, and the CONTINUATION never comes.
    let mut tls = http2_begun(&proxy, &origin.authority()).await;
    tls.write_all(&frame(1, 0x1, 1, &fields)).await.unwrap();
    let asked = Instant::now();
    let (said, _) = until_closed(&mut tls).await;
    assert!(asked.elapsed() >= SHORT, "closed after {:?}", asked.elapsed());
    let (last_stream, code) = goodbye(&said);
    assert_eq!((last_stream, code), (0, 1), "PROTOCOL_ERROR, and no stream was begun");

    // A HEADERS frame that stops in the middle of itself.
    let mut tls = http2_begun(&proxy, &origin.authority()).await;
    let whole = frame(1, 0x5, 1, &fields);
    tls.write_all(&whole[..whole.len() - 5]).await.unwrap();
    let asked = Instant::now();
    let (said, _) = until_closed(&mut tls).await;
    assert!(asked.elapsed() >= SHORT, "closed after {:?}", asked.elapsed());
    assert_eq!(goodbye(&said).1, 1);

    // Neither was a request: nothing went to the site, and no exchange is on record.
    assert!(origin.seen().is_empty());
    assert!(proxy.reader().entries().unwrap().is_empty());
    // A block that is finished in time is a request like any other, however slowly it came.
    let mut tls = http2_begun(&proxy, &origin.authority()).await;
    let (head, rest) = fields.split_at(10);
    tls.write_all(&frame(1, 0x1, 1, head)).await.unwrap();
    tokio::time::sleep(SHORT / 2).await;
    tls.write_all(&frame(9, 0x4, 1, rest)).await.unwrap();
    assert_eq!(proxy.entries(1).await.len(), 1);
}
