//! Throttling (stage 7, task 1): bandwidth per direction and latency per request, judged at
//! the client and at the site, over HTTP/1, HTTP/2, HTTP/3, a tunnel and an upgrade; never
//! by holding a body; only for what the rule matches; and, switched off or matching
//! nothing, changing not a byte.

mod common;
#[path = "common/h3.rs"]
mod h3c;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use geist_core::{Config, Proxy};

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

/// Byte `at` of every body the tests send: its place, so that a byte out of order or
/// changed is seen where it stands.
fn byte_at(at: u64) -> u8 {
    (at % 251) as u8
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len as u64).map(byte_at).collect()
}

/// How long `bytes` take at `kbps` through a bucket that starts full: what is beyond its
/// burst, at the rate. (As `geist_core::throttle` sizes the burst.)
fn expected(bytes: usize, kbps: u64) -> f64 {
    let rate = kbps as f64 * 1000.0 / 8.0;
    let burst = (rate * 0.05).clamp(512.0, 16384.0).max(rate * 0.02);
    (bytes as f64 - burst).max(0.0) / rate
}

/// `took` is what `bytes` at `kbps` take: not less (a little is given for the timer), and
/// not so much more that something else must have slowed it.
fn assert_paced(took: Duration, bytes: usize, kbps: u64, what: &str) {
    let (took, expected) = (took.as_secs_f64(), expected(bytes, kbps));
    assert!(took >= expected * 0.85 && took <= expected + 2.0, "{what}: {bytes} bytes at {kbps} kbit/s took {took:.3} s, expected {expected:.3} s");
}

const N: usize = 200_000;
const DOWN: u64 = 3200;
const UP: u64 = 1600;

/// A site for raw bytes. After an optional request head (answered `101` when it asks for an
/// upgrade, which makes the connection an upgrade's), the first byte says what it does: `u`
/// reads [`N`] bytes and answers `k`; `d` sends [`N`] pattern bytes and closes; `e` sends back
/// whatever comes, until the client closes.
async fn pipe_site() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut io = BufReader::new(tcp);
                if io.fill_buf().await.ok().is_some_and(|buf| buf.starts_with(b"GET ")) {
                    let mut line = String::new();
                    while io.read_line(&mut line).await.is_ok_and(|n| n > 0) && !line.ends_with("\r\n\r\n") {}
                    if io.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: pipe-test\r\n\r\n").await.is_err() {
                        return;
                    }
                }
                let mut command = [0u8; 1];
                if io.read_exact(&mut command).await.is_err() {
                    return;
                }
                match command[0] {
                    b'u' => {
                        let mut body = vec![0u8; N];
                        if io.read_exact(&mut body).await.is_ok() {
                            assert_eq!(body, pattern(N), "the bytes came out of order or changed");
                            let _ = io.write_all(b"k").await;
                        }
                    }
                    b'd' => {
                        let _ = io.write_all(&pattern(N)).await;
                        let _ = io.shutdown().await;
                    }
                    _ => {
                        let mut buf = vec![0u8; 4096];
                        while let Ok(n) = io.read(&mut buf).await {
                            if n == 0 || io.write_all(&buf[..n]).await.is_err() || io.flush().await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Up, then down, through a connection that `open` makes to the pipe site: how long each
/// took.
async fn both_ways<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut up: IO, mut down: IO) -> (Duration, Duration) {
    let began = Instant::now();
    up.write_all(b"u").await.unwrap();
    up.write_all(&pattern(N)).await.unwrap();
    let mut k = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(20), up.read_exact(&mut k)).await.expect("the site never took it all").unwrap();
    assert_eq!(&k, b"k");
    let took_up = began.elapsed();
    let began = Instant::now();
    down.write_all(b"d").await.unwrap();
    let got = read_to_close(&mut down).await;
    let took_down = began.elapsed();
    assert_eq!(got, pattern(N), "the bytes came out of order or changed");
    (took_up, took_down)
}

/// An upgrade through the proxy port to the pipe site: the connection once the `101` is in.
async fn upgraded(proxy: SocketAddr, site: SocketAddr) -> BufReader<TcpStream> {
    let mut io = BufReader::new(TcpStream::connect(proxy).await.unwrap());
    io.write_all(format!("GET http://{site}/pipe HTTP/1.1\r\nHost: {site}\r\nConnection: Upgrade\r\nUpgrade: pipe-test\r\n\r\n").as_bytes()).await.unwrap();
    let (head, text) = read_response_head(&mut io).await.unwrap();
    assert_eq!(head.status, 101, "{text}");
    io
}

/// One HTTP/2 connection through the proxy to `origin`.
async fn h2_connection(proxy: &TestProxy, origin: &TlsOrigin) -> h2::client::SendRequest<Bytes> {
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    send
}

/// A request over HTTP/2: when its response head came, and its body when it was all there.
async fn h2_exchange(send: &h2::client::SendRequest<Bytes>, method: &str, url: &str, body: Vec<u8>) -> (Duration, Duration, Vec<u8>) {
    let began = Instant::now();
    let mut send = send.clone().ready().await.unwrap();
    let request = http::Request::builder().method(method).uri(url).body(()).unwrap();
    let (response, mut stream) = send.send_request(request, body.is_empty()).unwrap();
    if !body.is_empty() {
        stream.send_data(Bytes::from(body), true).unwrap();
    }
    let response = tokio::time::timeout(Duration::from_secs(20), response).await.expect("no answer over HTTP/2").unwrap();
    let head = began.elapsed();
    let mut recv = response.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.unwrap();
        let _ = recv.flow_control().release_capacity(chunk.len());
        got.extend_from_slice(&chunk);
    }
    (head, began.elapsed(), got)
}

/// A POST of [`N`] pattern bytes through the proxy port, answered with what the origin was
/// told to answer: when the head came, when the body was all there, and the response.
async fn h1_post(proxy: SocketAddr, origin: &RawOrigin, io: Option<BufReader<TcpStream>>) -> (Duration, Duration, RawResponse, BufReader<TcpStream>) {
    let mut io = match io {
        Some(io) => io,
        None => BufReader::new(TcpStream::connect(proxy).await.unwrap()),
    };
    let began = Instant::now();
    io.write_all(format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {N}\r\n\r\n", origin.url("/up"), origin.authority()).as_bytes()).await.unwrap();
    io.write_all(&pattern(N)).await.unwrap();
    let (head, text) = tokio::time::timeout(Duration::from_secs(20), read_response_head(&mut io)).await.expect("no response").unwrap();
    let at_head = began.elapsed();
    let mut body = Vec::new();
    let mut reader = geist_core::http1::BodyReader::new(&mut io, geist_core::http1::response_framing("POST", &head));
    while let Some(chunk) = reader.chunk().await.unwrap() {
        body.extend_from_slice(&chunk);
    }
    (at_head, began.elapsed(), RawResponse { status: head.status, head: text, headers: head.headers, body }, io)
}

/// What an origin answers to be read as [`N`] pattern bytes.
fn big_answer() -> Vec<u8> {
    let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {N}\r\n\r\n").into_bytes();
    answer.extend_from_slice(&pattern(N));
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn throttling_limits_both_directions_to_the_rate() {
    let origin = origin_raw_h1();
    origin.respond_with(big_answer());
    let tls = origin_tls(&["h2", "http/1.1"]);
    let site = pipe_site().await;
    let rules = json!({"version": 1, "throttle": {"on": true, "down_kbps": DOWN, "up_kbps": UP}});
    let roots = tls.root_pem.clone();
    let proxy = proxy_with(rules, |cfg| {
        cfg.upstream.extra_roots_pem = Some(roots);
        cfg.quic.listen = Some("127.0.0.1:0".parse().unwrap());
    })
    .await;

    // HTTP/1: the request body up, the response body down.
    let (head, end, answer, _) = h1_post(proxy.addr, &origin, None).await;
    assert_eq!((answer.status, answer.body == pattern(N)), (200, true));
    assert_paced(head, N, UP, "HTTP/1, up");
    assert_paced(end - head, N, DOWN, "HTTP/1, down");
    assert_eq!(origin.seen()[0].body, pattern(N), "the site got the bytes out of order or changed");

    // HTTP/2: a body up to a site that sends it back.
    let send = h2_connection(&proxy, &tls).await;
    let (head, end, got) = h2_exchange(&send, "POST", &tls.url("/echo"), pattern(N)).await;
    assert_eq!(got, pattern(N));
    assert_paced(head, N, UP, "HTTP/2, up");
    assert_paced(end - head, N, DOWN, "HTTP/2, down");

    // HTTP/3, at the `--h3` listener: the same, both ways in one.
    let client = h3c::loopback_client(&proxy.ca_pem());
    let conn = client.connect(proxy.running().h3_addr().unwrap(), "localhost").unwrap().await.unwrap();
    let mut h3 = h3c::session(conn).await;
    let began = Instant::now();
    let answer = h3c::request(&mut h3, "POST", &format!("https://localhost:{}/echo", tls.addr.port()), &[], &pattern(N)).await.unwrap();
    let took = began.elapsed();
    assert_eq!((answer.status, answer.body == pattern(N)), (200, true));
    let at_least = expected(N, UP) + expected(N, DOWN);
    assert!(took.as_secs_f64() >= at_least * 0.85 && took.as_secs_f64() <= at_least + 3.0, "HTTP/3: {took:?}, expected {at_least:.3} s");

    // A tunnel that is not read, both ways.
    let (up, down) = both_ways(connect_through(proxy.addr, &site.to_string()).await, connect_through(proxy.addr, &site.to_string()).await).await;
    assert_paced(up, N, UP, "tunnel, up");
    assert_paced(down, N, DOWN, "tunnel, down");

    // An upgrade (what a WebSocket is), both ways.
    let (up, down) = both_ways(upgraded(proxy.addr, site).await, upgraded(proxy.addr, site).await).await;
    assert_paced(up, N, UP, "upgrade, up");
    assert_paced(down, N, DOWN, "upgrade, down");

    // Every one of them says so, by the rule and in words.
    let entries = proxy.entries(7).await;
    for entry in &entries {
        match entry.kind.as_str() {
            "tunnel" => assert!(entry.json["reason"].as_str().unwrap().contains("throttle: 3200 kbit/s down, 1600 kbit/s up"), "{}", entry.line),
            _ => {
                let raw = proxy.reader().raw(entry.seq).unwrap();
                assert_eq!(raw.rules, ["throttle"], "{}", entry.line);
                assert!(raw.notes.iter().any(|n| n.starts_with("throttle: 3200 kbit/s down, 1600 kbit/s up, no latency, for this client connection")), "{:?}", raw.notes);
            }
        }
    }
}

/// How long each part of [`latency_is_added_once_per_request`] took, by what it is.
struct LatencyRun {
    h1: Vec<Duration>,
    h2_a: Duration,
    h2_b: Duration,
    h2_both: Duration,
    tunnel_first: Duration,
    tunnel_later: Duration,
}

/// Three requests on one HTTP/1 connection, two streams at once on one HTTP/2 connection,
/// and a tunnel's first byte and a later one, each timed.
async fn latency_run(proxy: &TestProxy, origin: &RawOrigin, tls: &TlsOrigin, site: SocketAddr) -> LatencyRun {
    let mut client = proxy.connect().await;
    let mut h1 = Vec::new();
    for n in 0..3 {
        let began = Instant::now();
        client.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url(&format!("/{n}")), origin.authority()).as_bytes()).await.unwrap();
        let answer = read_response(&mut client, "GET").await.unwrap();
        assert_eq!(answer.body, pattern(65536));
        h1.push(began.elapsed());
    }
    let send = h2_connection(proxy, tls).await;
    let (url_a, url_b) = (tls.url("/a"), tls.url("/b"));
    let began = Instant::now();
    let (a, b) = tokio::join!(h2_exchange(&send, "GET", &url_a, Vec::new()), h2_exchange(&send, "GET", &url_b, Vec::new()));
    let h2_both = began.elapsed();
    let mut tunnel = connect_through(proxy.addr, &site.to_string()).await;
    let began = Instant::now();
    tunnel.write_all(b"ex").await.unwrap();
    let mut echoed = [0u8; 1];
    tunnel.read_exact(&mut echoed).await.unwrap();
    let tunnel_first = began.elapsed();
    let began = Instant::now();
    tunnel.write_all(b"y").await.unwrap();
    tunnel.read_exact(&mut echoed).await.unwrap();
    let tunnel_later = began.elapsed();
    LatencyRun { h1, h2_a: a.0, h2_b: b.0, h2_both, tunnel_first, tunnel_later }
}

#[tokio::test(flavor = "multi_thread")]
async fn latency_is_added_once_per_request() {
    const LATENCY: f64 = 0.4;
    let origin = origin_raw_h1();
    // Many pieces of body: latency is not added per piece.
    let mut answer = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n".to_vec();
    answer.extend_from_slice(&pattern(65536));
    origin.respond_with(answer);
    let tls = origin_tls(&["h2", "http/1.1"]);
    let site = pipe_site().await;
    let rules = json!({"version": 1, "throttle": {"on": false, "latency_ms": 400}});
    let roots = tls.root_pem.clone();
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(roots)).await;
    // The same, first without the latency and then with it: what the latency added is the
    // difference, whatever else this machine is busy with. Added once: at least the latency,
    // and well short of it twice over.
    let without = latency_run(&proxy, &origin, &tls, site).await;
    let mut on = proxy.running().rules();
    on.throttle.on = true;
    proxy.running().set_rules(on).unwrap();
    let with = latency_run(&proxy, &origin, &tls, site).await;
    let once = |took: Duration, baseline: Duration, what: &str| {
        let added = took.as_secs_f64() - baseline.as_secs_f64();
        assert!(took.as_secs_f64() >= LATENCY - 0.01 && added < LATENCY * 1.75, "{what}: {took:?} with the latency, {baseline:?} without");
    };

    // HTTP/1: three requests on one connection, each once.
    for (n, (took, baseline)) in with.h1.iter().zip(&without.h1).enumerate() {
        once(*took, *baseline, &format!("HTTP/1 request {n}"));
    }
    // HTTP/2: two streams at once each wait for their own, not one after the other.
    once(with.h2_a, without.h2_a, "HTTP/2 a");
    once(with.h2_b, without.h2_b, "HTTP/2 b");
    once(with.h2_both, without.h2_both, "HTTP/2, both");
    // A tunnel: its first byte from the site waits, the later ones do not.
    once(with.tunnel_first, without.tunnel_first, "tunnel, first byte");
    let added = with.tunnel_later.as_secs_f64() - without.tunnel_later.as_secs_f64();
    assert!(added < LATENCY / 2.0, "tunnel, a later byte: {:?} with the latency, {:?} without", with.tunnel_later, without.tunnel_later);

    let entries = proxy.entries(12).await;
    let raw = proxy.reader().raw(entries.iter().filter(|entry| entry.kind == "http").nth(5).unwrap().seq).unwrap();
    assert!(raw.notes.iter().any(|n| n == "throttle: down not limited, up not limited, 400 ms latency, for this client connection"), "{:?}", raw.notes);
    // What the site took is recorded as it was: the latency is not the site's.
    assert!(raw.timings.wait.unwrap() < 200.0, "{:?}", raw.timings);
}

/// An origin that answers every GET with a body of 256 MiB of pattern bytes, written as
/// fast as it is taken, and reads every POST's body checking it: how much it has written
/// and read, and whether anything read was out of place.
struct Endless {
    addr: SocketAddr,
    written: Arc<AtomicU64>,
    read: Arc<AtomicU64>,
    wrong: Arc<AtomicBool>,
}

const ENDLESS: u64 = 256 << 20;

async fn endless_origin() -> Endless {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (written, read, wrong) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
    let counters = (written.clone(), read.clone(), wrong.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (written, read, wrong) = counters.clone();
            tokio::spawn(async move {
                let mut io = BufReader::new(tcp);
                let Ok(head) = geist_core::http1::read_request_head(&mut io).await else { return };
                if head.method == "GET" {
                    if io.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {ENDLESS}\r\n\r\n").as_bytes()).await.is_err() {
                        return;
                    }
                    let mut at = 0u64;
                    while at < ENDLESS {
                        let piece: Vec<u8> = (at..at + 65536).map(byte_at).collect();
                        if io.write_all(&piece).await.is_err() {
                            return;
                        }
                        at += 65536;
                        written.store(at, Ordering::SeqCst);
                    }
                } else {
                    let mut buf = vec![0u8; 65536];
                    let mut at = 0u64;
                    while let Ok(n) = io.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        if buf[..n].iter().enumerate().any(|(i, b)| *b != byte_at(at + i as u64)) {
                            wrong.store(true, Ordering::SeqCst);
                        }
                        at += n as u64;
                        read.store(at, Ordering::SeqCst);
                    }
                }
            });
        }
    });
    Endless { addr, written, read, wrong }
}

#[tokio::test(flavor = "multi_thread")]
async fn throttling_slows_but_never_buffers_a_body_whole() {
    const KBPS: u64 = 1600;
    const RATE: f64 = 200_000.0;
    // At most this much is anywhere between the two ends: the sockets' buffers on both
    // sides of the proxy and what the proxy holds (about 2 MiB were seen on a Mac). The
    // body is 256 MiB.
    const WINDOW: u64 = 8 << 20;
    let origin = endless_origin().await;
    let rules = json!({"version": 1, "throttle": {"on": true, "down_kbps": KBPS, "up_kbps": KBPS}});
    let proxy = proxy_with(rules, |_| {}).await;
    let watch = Duration::from_millis(1500);

    // Down: the client reads as fast as it can for a while.
    let mut client = proxy.connect().await;
    client.write_all(format!("GET http://{}/endless HTTP/1.1\r\nHost: {}\r\n\r\n", origin.addr, origin.addr).as_bytes()).await.unwrap();
    let (head, _) = read_response_head(&mut client).await.unwrap();
    assert_eq!(head.status, 200);
    let began = Instant::now();
    let mut got = 0u64;
    let mut buf = vec![0u8; 65536];
    while began.elapsed() < watch {
        let Ok(read) = tokio::time::timeout(Duration::from_millis(100), client.read(&mut buf)).await else { continue };
        let n = read.unwrap();
        assert!(n > 0, "the body ended early");
        assert!(buf[..n].iter().enumerate().all(|(i, b)| *b == byte_at(got + i as u64)), "a byte out of place at {got}");
        got += n as u64;
    }
    let seconds = began.elapsed().as_secs_f64();
    let written = origin.written.load(Ordering::SeqCst);
    assert!(got as f64 <= RATE * seconds + 32768.0 && got as f64 >= RATE * seconds * 0.6, "the client got {got} bytes in {seconds:.2} s at {RATE} B/s");
    assert!(written < WINDOW, "the site could write {written} bytes while the client was let {got}: the body was taken in, not passed on");
    drop(client);

    // Up: the client writes as fast as it may.
    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client.write_all(format!("POST http://{}/endless HTTP/1.1\r\nHost: {}\r\nContent-Length: {ENDLESS}\r\n\r\n", origin.addr, origin.addr).as_bytes()).await.unwrap();
    let sent = Arc::new(AtomicU64::new(0));
    let counting = sent.clone();
    let writer = tokio::spawn(async move {
        let mut at = 0u64;
        while at < ENDLESS {
            let piece: Vec<u8> = (at..at + 65536).map(byte_at).collect();
            if client.write_all(&piece).await.is_err() {
                return;
            }
            at += 65536;
            counting.store(at, Ordering::SeqCst);
        }
    });
    tokio::time::sleep(watch).await;
    let (sent, read) = (sent.load(Ordering::SeqCst), origin.read.load(Ordering::SeqCst));
    writer.abort();
    assert!(!origin.wrong.load(Ordering::SeqCst), "the site got a byte out of place");
    assert!(read as f64 <= RATE * 1.5 + 32768.0 && read as f64 >= RATE * 1.5 * 0.6, "the site got {read} bytes in 1.5 s at {RATE} B/s");
    assert!(sent < WINDOW, "the client could write {sent} bytes while the site was let {read}: the body was taken in, not passed on");
}

#[tokio::test(flavor = "multi_thread")]
async fn throttling_only_the_matching_hosts() {
    let (slow, fast) = (origin_raw_h1(), origin_raw_h1());
    slow.respond_with(big_answer());
    fast.respond_with(big_answer());
    let site = pipe_site().await;
    let other_site = pipe_site().await;
    // Slow enough that what is not slowed is told from what is by a wide margin, however
    // busy this machine is: N bytes take two seconds at this rate.
    const SLOW: u64 = 800;
    let rules = json!({"version": 1, "throttle": {"on": true, "down_kbps": SLOW, "match": [{"host": "127.0.0.1", "port": slow.addr.port()}, {"host": "127.0.0.1", "port": site.port()}]}});
    let proxy = proxy_with(rules, |_| {}).await;
    let get = |origin: &RawOrigin| format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.url("/x"), origin.authority());
    // Not slowed: done in less than half the time the throttle takes.
    let not_slowed = Duration::from_secs_f64(expected(N, SLOW) / 2.0);

    let began = Instant::now();
    assert_eq!(raw_exchange(proxy.addr, "GET", get(&slow).as_bytes()).await.body, pattern(N));
    assert_paced(began.elapsed(), N, SLOW, "the host it matches");
    let began = Instant::now();
    assert_eq!(raw_exchange(proxy.addr, "GET", get(&fast).as_bytes()).await.body, pattern(N));
    assert!(began.elapsed() < not_slowed, "a host it does not match: {:?}", began.elapsed());
    // Tunnels likewise, by host and port.
    let (_, down) = both_ways(connect_through(proxy.addr, &site.to_string()).await, connect_through(proxy.addr, &site.to_string()).await).await;
    assert_paced(down, N, SLOW, "a tunnel it matches");
    let (up, down) = both_ways(connect_through(proxy.addr, &other_site.to_string()).await, connect_through(proxy.addr, &other_site.to_string()).await).await;
    assert!(up < not_slowed && down < not_slowed, "a tunnel it does not match: {up:?} {down:?}");

    // Only what it slowed says so.
    let entries = proxy.entries(6).await;
    let mut slowed = 0;
    for entry in &entries {
        let (target, throttled) = match entry.kind.as_str() {
            "tunnel" => (entry.json["host"].as_str().unwrap().to_string(), entry.json["reason"].as_str().unwrap().contains("throttle")),
            _ => {
                let raw = proxy.reader().raw(entry.seq).unwrap();
                (raw.url.clone(), raw.rules == ["throttle"])
            }
        };
        let matched = target.contains(&format!(":{}", slow.addr.port())) || target.contains(&format!(":{}", site.port()));
        assert_eq!(throttled, matched, "{target}: {}", entry.line);
        slowed += usize::from(throttled);
    }
    assert_eq!(slowed, 3, "{entries:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_shares_one_bandwidth_when_the_rule_says_so() {
    let origin = origin_raw_h1();
    origin.respond_with(big_answer());
    let get = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.url("/x"), origin.authority());
    for (per_host, expected_total) in [(false, expected(N, DOWN)), (true, expected(2 * N, DOWN))] {
        let rules = json!({"version": 1, "throttle": {"on": true, "down_kbps": DOWN, "per_host": per_host}});
        let proxy = proxy_with(rules, |_| {}).await;
        let began = Instant::now();
        let (a, b) = tokio::join!(raw_exchange(proxy.addr, "GET", get.as_bytes()), raw_exchange(proxy.addr, "GET", get.as_bytes()));
        assert_eq!((a.body == pattern(N), b.body == pattern(N)), (true, true));
        let took = began.elapsed().as_secs_f64();
        assert!(took >= expected_total * 0.85 && took <= expected_total + 1.0, "per_host {per_host}: two connections took {took:.3} s, expected {expected_total:.3} s");
        let entries = proxy.entries(2).await;
        let raw = proxy.reader().raw(entries[0].seq).unwrap();
        let whose = if per_host { "shared by every connection to 127.0.0.1".to_string() } else { "for this client connection".to_string() };
        assert!(raw.notes.iter().any(|n| n.starts_with("throttle: ") && n.ends_with(&whose)), "{:?}", raw.notes);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_throttle_changes_nothing() {
    let origin = origin_raw_h1();
    origin.respond_with(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nETag: \"v1\"\r\nSet-Cookie: a=1\r\nContent-Length: 2\r\n\r\nok".to_vec());
    let site = pipe_site().await;
    let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    // No rule file; a throttle that is off (with its numbers and a preset); one that is on
    // and matches another host.
    let proxies = [
        start_proxy(|_| {}).await,
        proxy_with(json!({"version": 1, "throttle": {"on": false, "preset": "3g", "down_kbps": 8, "up_kbps": 8, "latency_ms": 900}}), |_| {}).await,
        proxy_with(json!({"version": 1, "throttle": {"on": true, "preset": "3g", "per_host": true, "match": [{"host": "127.0.0.1", "port": elsewhere}]}}), |_| {}).await,
    ];
    let auth = origin.authority();
    let get = format!("GET {} HTTP/1.1\r\nHost: {auth}\r\nX-Zebra: 1\r\nCookie: k=v\r\nAccept: */*\r\nConnection: close\r\n\r\n", origin.url("/a?x=1"));
    let post = format!("POST {} HTTP/1.1\r\nHost: {auth}\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n3\r\n wo\r\n0\r\n\r\n", origin.url("/b"));
    let mut answers = Vec::new();
    for proxy in &proxies {
        let mut one = Vec::new();
        for request in [&get, &post] {
            let mut tcp = TcpStream::connect(proxy.addr).await.unwrap();
            tcp.write_all(request.as_bytes()).await.unwrap();
            one.push(read_to_close(&mut tcp).await);
        }
        // A tunnel: what comes back is what went.
        let mut tunnel = connect_through(proxy.addr, &site.to_string()).await;
        tunnel.write_all(b"e\x00\x01\xffbytes").await.unwrap();
        let mut echoed = vec![0u8; 8];
        tunnel.read_exact(&mut echoed).await.unwrap();
        drop(tunnel);
        one.push(echoed);
        answers.push(one);
        proxy.entries(3).await;
    }
    // At the client: the same bytes from each.
    assert!(answers.iter().all(|one| *one == answers[0]), "{answers:?}");
    assert_eq!(answers[0][2], b"\x00\x01\xffbytes");
    // At the site: the bytes of every head and body are the same, whichever proxy they came through.
    let seen = origin.seen();
    assert_eq!(seen.len(), 6);
    for pair in seen.chunks(2) {
        assert_eq!((&pair[0].head, &pair[1].head, &pair[1].body), (&seen[0].head, &seen[1].head, &seen[1].body));
    }
    // In the record: nothing says a throttle was there.
    for proxy in &proxies {
        let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
        assert!(!index.contains("\"rules\"") && !index.contains("throttle"), "{index}");
        for seq in 1..=2 {
            let raw = proxy.reader().raw(seq).unwrap();
            assert!(raw.rules.is_empty() && !raw.notes.iter().any(|n| n.contains("throttle")), "{raw:#?}");
            let keys = |proxy: &TestProxy| serde_json::from_str::<Value>(&proxy.reader().raw_json(seq).unwrap()).unwrap().as_object().unwrap().keys().cloned().collect::<Vec<_>>();
            assert_eq!(keys(proxy), keys(&proxies[0]));
        }
    }
}

/// Throttled HTTP/2 uploads hold what has come of their bodies for as long as the throttle
/// takes, at most their streams' own windows — never the connection's: an upload on the
/// same connection that is not throttled goes at once. (Four bodies of 256 KiB each, held,
/// are the proxy's whole connection window.)
#[tokio::test(flavor = "multi_thread")]
async fn throttled_uploads_do_not_hold_up_the_other_streams_of_their_connection() {
    let tls = origin_tls(&["h2", "http/1.1"]);
    let rules = json!({"version": 1, "throttle": {"on": true, "up_kbps": 64, "match": [{"path": "/slow"}]}});
    let roots = tls.root_pem.clone();
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(roots)).await;
    let send = h2_connection(&proxy, &tls).await;
    let slow_url = tls.url("/slow");
    let mut slow = Vec::new();
    for _ in 0..4 {
        let (send, url) = (send.clone(), slow_url.clone());
        slow.push(tokio::spawn(async move { h2_exchange(&send, "POST", &url, pattern(300 * 1024)).await }));
    }
    // Until the slow bodies have filled what they may of the proxy's windows.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let began = Instant::now();
    let fast = tokio::time::timeout(Duration::from_secs(20), h2_exchange(&send, "POST", &tls.url("/fast"), pattern(300 * 1024))).await.expect("the upload that is not throttled never ended");
    assert!(began.elapsed() < Duration::from_secs(5), "an upload that is not throttled waited {:?} behind throttled ones on its connection", began.elapsed());
    assert!(fast.1 < Duration::from_secs(5), "{:?}", fast.1);
    assert!(tls.seen().iter().any(|seen| seen.target == "/fast"));
    for task in slow {
        task.abort();
    }
}
