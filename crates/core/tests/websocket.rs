//! WebSocket: the frames of an upgraded connection are recorded as they pass, and what
//! passes is not touched by that.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::{Compress, Compression, FlushCompress};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use geist_core::http1;
use geist_core::ws::WS_RECORD_CAP;

use common::{RawResponse, TestProxy, connect_through, noise, origin_raw_h1, raw_exchange, start_proxy, tls_connect};

const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const KEY: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

/// One frame as a client sends it: masked, with the shortest length field that fits.
fn frame(fin: bool, rsv1: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![(u8::from(fin) << 7) | (u8::from(rsv1) << 6) | opcode];
    match payload.len() {
        n if n < 126 => out.push(0x80 | n as u8),
        n if n < 65536 => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&KEY);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ KEY[i % 4]));
    out
}

/// A site on loopback that answers the first request with `101` and from then on sends
/// back whatever it receives, byte for byte (so its "frames" are the client's, mask and
/// all). It keeps what it received after the head.
struct Site {
    addr: SocketAddr,
    root_pem: String,
    received: Arc<Mutex<Vec<u8>>>,
}

fn site(tls: bool, extensions: Option<&'static str>) -> Site {
    let (config, root_pem) = common::test_server_config(&["http/1.1"]);
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let received: Arc<Mutex<Vec<u8>>> = Arc::default();
    let keep = received.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, keep) = (acceptor.clone(), keep.clone());
            tokio::spawn(async move {
                if tls {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        echo(tls, extensions, keep).await;
                    }
                } else {
                    echo(tcp, extensions, keep).await;
                }
            });
        }
    });
    Site { addr, root_pem, received }
}

async fn echo<IO: AsyncRead + AsyncWrite + Unpin>(io: IO, extensions: Option<&str>, keep: Arc<Mutex<Vec<u8>>>) {
    let mut io = BufReader::new(io);
    if http1::read_request_head(&mut io).await.is_err() {
        return;
    }
    let mut head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n".to_string();
    if let Some(extensions) = extensions {
        head.push_str(&format!("Sec-WebSocket-Extensions: {extensions}\r\n"));
    }
    head.push_str("\r\n");
    if io.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match io.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                keep.lock().unwrap().extend_from_slice(&buf[..n]);
                if io.write_all(&buf[..n]).await.is_err() || io.flush().await.is_err() {
                    return;
                }
            }
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A client's connection to `site` through the proxy, upgraded: plain (the request in
/// absolute form on the proxy port) or through `CONNECT` and the proxy's own certificate.
async fn upgraded(proxy: &TestProxy, site: &Site, tls: bool) -> BufReader<Box<dyn Stream>> {
    let authority = site.addr.to_string();
    let (io, target): (Box<dyn Stream>, String) = if tls {
        let tcp = connect_through(proxy.addr, &authority).await;
        (Box::new(tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap()), "/chat".to_string())
    } else {
        (Box::new(TcpStream::connect(proxy.addr).await.unwrap()), format!("http://{authority}/chat"))
    };
    let mut io = BufReader::new(io);
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    io.write_all(request.as_bytes()).await.unwrap();
    let (head, text) = common::read_response_head(&mut io).await.unwrap();
    assert_eq!(head.status, 101, "{text}");
    io
}

/// Sends `bytes` and reads as many back, both at once: the echo of a large frame comes
/// while it is still being sent.
async fn round_trip(io: &mut BufReader<Box<dyn Stream>>, bytes: &[u8]) -> Vec<u8> {
    let mut back = vec![0u8; bytes.len()];
    let (mut read, mut write) = tokio::io::split(io);
    let both = async {
        let sent = async {
            write.write_all(bytes).await.unwrap();
            write.flush().await.unwrap();
        };
        let got = async { read.read_exact(&mut back).await.map(|_| ()).expect("the connection ended before everything had come back") };
        tokio::join!(sent, got);
    };
    tokio::time::timeout(Duration::from_secs(30), both).await.expect("no echo in 30 s");
    back
}

async fn start(site: &Site) -> TestProxy {
    let root = site.root_pem.clone();
    start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(root);
        cfg.api = Some("127.0.0.1:0".parse().unwrap());
    })
    .await
}

/// hello, three bytes that are not text, and a close with a code and a reason; each sent
/// when the one before has come back.
async fn small_talk(io: &mut BufReader<Box<dyn Stream>>) {
    for message in [frame(true, false, TEXT, b"hello"), frame(true, false, BINARY, b"\x00\xff\x00"), frame(true, false, CLOSE, b"\x03\xe8bye")] {
        assert_eq!(round_trip(io, &message).await, message);
    }
    let _ = io.get_mut().shutdown().await;
}

fn keys(value: &Value) -> Vec<&str> {
    value.as_object().unwrap_or_else(|| panic!("not an object: {value}")).keys().map(String::as_str).collect()
}

async fn api_get(proxy: &TestProxy, path: &str) -> RawResponse {
    let api = proxy.running().api_addr().expect("the API was asked for");
    raw_exchange(api, "GET", format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", api.port()).as_bytes()).await
}

fn index_lines(proxy: &TestProxy) -> Vec<Value> {
    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    index.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_are_recorded_in_order_with_direction() {
    for tls in [false, true] {
        let site = site(tls, None);
        let proxy = start(&site).await;
        let mut io = upgraded(&proxy, &site, tls).await;
        small_talk(&mut io).await;
        drop(io);
        proxy.entries(1).await;

        let reader = proxy.reader();
        assert_eq!(reader.ws_path(1), proxy.session_dir().join("raw/ws/000001.jsonl"));
        let frames = reader.ws_frames(1).unwrap();
        let seen: Vec<(&str, &str, Vec<u8>)> = frames
            .iter()
            .map(|f| (f["dir"].as_str().unwrap(), f["opcode"].as_str().unwrap(), BASE64.decode(f["payload_b64"].as_str().unwrap()).unwrap()))
            .collect();
        let want: Vec<(&str, &str, Vec<u8>)> = vec![
            ("in", "text", b"hello".to_vec()),
            ("out", "text", b"hello".to_vec()),
            ("in", "binary", b"\x00\xff\x00".to_vec()),
            ("out", "binary", b"\x00\xff\x00".to_vec()),
            ("in", "close", b"\x03\xe8bye".to_vec()),
            ("out", "close", b"\x03\xe8bye".to_vec()),
        ];
        assert_eq!(seen, want, "tls {tls}");
        let mut before = None;
        for f in &frames {
            assert_eq!(keys(f), ["t", "dir", "opcode", "fin", "rsv1", "masked", "length", "payload_b64", "truncated"]);
            assert_eq!((&f["fin"], &f["rsv1"], &f["masked"], &f["truncated"]), (&json!(true), &json!(false), &json!(true), &json!(false)), "{f}");
            let t = time::OffsetDateTime::parse(f["t"].as_str().unwrap(), &time::format_description::well_known::Rfc3339).unwrap();
            assert!(before.is_none_or(|before| before <= t), "{frames:?}");
            before = Some(t);
        }
        assert_eq!(frames[0]["length"], 5);
        // The file is as private as the rest of the session.
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(reader.ws_path(1)).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(proxy.session_dir().join("raw/ws")).unwrap().permissions().mode() & 0o777, 0o700);

        // An exchange that was no WebSocket has no frames, and that is not an error.
        assert!(reader.ws_frames(2).unwrap().is_empty());
        let raw = reader.raw(1).unwrap();
        assert!(raw.notes.iter().any(|n| n.contains("3 WebSocket frames from the client and 3 from the site are in raw/ws/000001.jsonl")), "{:?}", raw.notes);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bytes_reach_both_sides_unchanged() {
    const LARGE: usize = 3 << 20;
    for tls in [false, true] {
        let site = site(tls, None);
        let proxy = start(&site).await;
        let mut io = upgraded(&proxy, &site, tls).await;
        let large = noise(LARGE);
        let mut sent = frame(true, false, TEXT, b"before");
        sent.extend_from_slice(&frame(true, false, BINARY, &large));
        sent.extend_from_slice(&frame(false, false, TEXT, b"in two "));
        sent.extend_from_slice(&frame(true, false, PING, b""));
        sent.extend_from_slice(&frame(true, false, 0, b"pieces"));
        // And an end that is no frame at all: it is the client's business what it sends.
        sent.extend_from_slice(b"\xff\xff not a frame");

        let back = round_trip(&mut io, &sent).await;
        assert!(back == sent, "what the client got back differs from what it sent (tls {tls})");
        assert!(*site.received.lock().unwrap() == sent, "what the site received differs from what the client sent (tls {tls})");
        let _ = io.get_mut().shutdown().await;
        drop(io);
        proxy.entries(1).await;

        let frames = proxy.reader().ws_frames(1).unwrap();
        let from_client: Vec<&Value> = frames.iter().filter(|f| f["dir"] == "in").collect();
        let from_site: Vec<&Value> = frames.iter().filter(|f| f["dir"] == "out").collect();
        for side in [&from_client, &from_site] {
            let shape: Vec<(&str, u64, bool, bool)> =
                side.iter().map(|f| (f["opcode"].as_str().unwrap(), f["length"].as_u64().unwrap(), f["fin"].as_bool().unwrap(), f["truncated"].as_bool().unwrap())).collect();
            assert_eq!(
                shape,
                [("text", 6, true, false), ("binary", LARGE as u64, true, true), ("text", 7, false, false), ("ping", 0, true, false), ("continuation", 6, true, false)],
                "tls {tls}"
            );
            let recorded = BASE64.decode(side[1]["payload_b64"].as_str().unwrap()).unwrap();
            assert!(recorded == large[..WS_RECORD_CAP], "the recorded part of the large frame is its unmasked start");
        }
        let raw = proxy.reader().raw(1).unwrap();
        assert!(raw.notes.iter().any(|n| n.contains("the last 14 bytes from the client were not WebSocket frames and are not recorded")), "{:?}", raw.notes);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn index_has_open_and_close_lines_with_counts_and_close_code() {
    let site = site(false, Some("permessage-deflate; client_max_window_bits=15"));
    let proxy = start(&site).await;
    let mut io = upgraded(&proxy, &site, false).await;
    // While it is open, the index says so.
    let open = json!({"kind": "ws", "seq": 1, "event": "open", "extensions": "permessage-deflate; client_max_window_bits=15"});
    assert_eq!(index_lines(&proxy).iter().map(|l| l["kind"].as_str().unwrap()).collect::<Vec<_>>(), ["begin", "ws"]);
    small_talk(&mut io).await;
    drop(io);
    let entries = proxy.entries(1).await;
    // The reader's entries are the exchanges and tunnels, as before.
    assert_eq!((entries[0].kind.as_str(), entries[0].seq, &entries[0].json["status"]), ("http", 1, &json!(101)));

    let lines = index_lines(&proxy);
    assert_eq!(lines.iter().map(|l| l["kind"].as_str().unwrap()).collect::<Vec<_>>(), ["begin", "ws", "ws", "http"]);
    assert_eq!(lines[1], open);
    assert_eq!(keys(&lines[1]), ["kind", "seq", "event", "extensions"]);
    assert_eq!(
        lines[2],
        json!({"kind": "ws", "seq": 1, "event": "close", "frames_in": 3, "frames_out": 3, "bytes_in": 13, "bytes_out": 13, "code": 1000, "reason": "bye"})
    );
    assert_eq!(keys(&lines[2]), ["kind", "seq", "event", "frames_in", "frames_out", "bytes_in", "bytes_out", "code", "reason"]);

    // A connection that ends without a close frame has no code; one without extensions
    // says so with an empty string.
    let bare = self::site(false, None);
    let mut io = upgraded(&proxy, &bare, false).await;
    let hello = frame(true, false, TEXT, b"hello");
    assert_eq!(round_trip(&mut io, &hello).await, hello);
    drop(io);
    proxy.entries(2).await;
    let lines = index_lines(&proxy);
    let of_second: Vec<&Value> = lines.iter().filter(|l| l["kind"] == "ws" && l["seq"] == 2).collect();
    assert_eq!(of_second[0]["extensions"], "");
    assert_eq!((&of_second[1]["frames_in"], &of_second[1]["code"], &of_second[1]["reason"]), (&json!(1), &Value::Null, &Value::Null), "{}", of_second[1]);

    // An upgrade to something else is copied unread, as before.
    let request = format!("GET http://{0}/other HTTP/1.1\r\nHost: {0}\r\nUpgrade: other-protocol\r\nConnection: Upgrade\r\n\r\n", bare.addr);
    let mut tcp = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    tcp.write_all(request.as_bytes()).await.unwrap();
    assert_eq!(common::read_response_head(&mut tcp).await.unwrap().0.status, 101);
    tcp.write_all(&hello).await.unwrap();
    let mut back = vec![0u8; hello.len()];
    tokio::time::timeout(Duration::from_secs(10), tcp.read_exact(&mut back)).await.expect("no echo").unwrap();
    drop(tcp);
    proxy.entries(3).await;
    assert!(!index_lines(&proxy).iter().any(|l| l["kind"] == "ws" && l["seq"] == 3));
    assert!(!proxy.reader().ws_path(3).exists());
    assert!(proxy.reader().raw(3).unwrap().notes.iter().any(|n| n.contains("they are not recorded")));
}

/// The lines of the message list in an exchange's text, each without its time of day.
fn message_list(text: &str) -> Vec<String> {
    let (_, list) = text.split_once("\n=== WEBSOCKET").unwrap_or_else(|| panic!("no message list in:\n{text}"));
    let mut lines = list.lines();
    assert_eq!(lines.next(), Some(" (the frames as they passed are in raw/ws/000001.jsonl)"));
    lines
        .map(|line| match line.as_bytes().get(..14) {
            // `15:04:05.000  `
            Some(stamp) if stamp[2] == b':' && stamp[5] == b':' && stamp[8] == b'.' && &stamp[12..] == b"  " => line[14..].to_string(),
            _ => line.to_string(),
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn show_prints_the_messages() {
    let site = site(true, None);
    let proxy = start(&site).await;
    let mut io = upgraded(&proxy, &site, true).await;
    let hello = frame(true, false, TEXT, b"hello");
    assert_eq!(round_trip(&mut io, &hello).await, hello);

    // While the connection is open the exchange has no text of its own yet: what is shown
    // is made from what is on disk, and the messages so far are part of it.
    let reader = proxy.reader();
    let live = reader.detail(1).unwrap();
    assert!(live.contains("unfinished: "), "{live}");
    assert_eq!(message_list(&live), [">>> #0  text  5 bytes", "hello", "<<< #1  text  5 bytes", "hello"]);

    for message in [frame(true, false, BINARY, b"\x00\xff\x00"), frame(true, false, TEXT, b"two\nlines"), frame(true, false, PING, b""), frame(true, false, CLOSE, b"\x03\xe8bye")] {
        assert_eq!(round_trip(&mut io, &message).await, message);
    }
    let _ = io.get_mut().shutdown().await;
    drop(io);
    proxy.entries(1).await;

    let want = [
        ">>> #0  text  5 bytes",
        "hello",
        "<<< #1  text  5 bytes",
        "hello",
        ">>> #2  binary  3 bytes",
        "[binary] 00 ff 00",
        "<<< #3  binary  3 bytes",
        "[binary] 00 ff 00",
        ">>> #4  text  9 bytes",
        "two\\nlines",
        "<<< #5  text  9 bytes",
        "two\\nlines",
        ">>> #6  ping  0 bytes",
        "<<< #7  ping  0 bytes",
        ">>> #8  close  1000 \"bye\"",
        "<<< #9  close  1000 \"bye\"",
    ];
    let text = reader.detail(1).unwrap();
    assert!(text.contains("\n<<< RESPONSE"), "{text}");
    assert_eq!(message_list(&text), want);
    // It is in the file, for whoever reads the session with grep.
    assert_eq!(std::fs::read_to_string(proxy.session_dir().join("http/000001.txt")).unwrap(), text);
    // The messages alone, as `show SESSION SEQ --ws` prints them.
    let alone = reader.ws_text(1).unwrap();
    assert_eq!(message_list(&format!("\n{alone}")), want);
    assert!(alone.starts_with("=== WEBSOCKET"), "{alone}");
}

/// A message as permessage-deflate sends it, from a compressor that keeps its window.
fn deflated(compress: &mut Compress, text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 64);
    compress.compress_vec(text, &mut out, FlushCompress::Sync).unwrap();
    out.truncate(out.len() - 4);
    out
}

fn unix_ms(rfc3339: &str) -> i64 {
    let t = time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339).unwrap();
    (t.unix_timestamp_nanos() / 1_000_000) as i64
}

#[tokio::test(flavor = "multi_thread")]
async fn api_websocket_endpoint_returns_joined_inflated_messages() {
    let site = site(true, Some("permessage-deflate"));
    let proxy = start(&site).await;
    let mut io = upgraded(&proxy, &site, true).await;
    let first = "{\"type\":\"subscribe\",\"channel\":\"orders\",\"token\":\"0123456789abcdef\"}";
    let second = "{\"type\":\"subscribe\",\"channel\":\"trades\",\"token\":\"0123456789abcdef\"}";
    let mut compress = Compress::new(Compression::default(), false);
    let one = deflated(&mut compress, first.as_bytes());
    let two = deflated(&mut compress, second.as_bytes());
    let (a, b) = one.split_at(9);
    for message in [
        [frame(false, true, TEXT, a), frame(true, false, 0, b)].concat(),
        frame(true, true, TEXT, &two),
        frame(true, false, BINARY, b"\x00\xff\x00"),
        frame(true, false, PING, b"p"),
        frame(true, false, CLOSE, b"\x03\xe9going"),
    ] {
        assert_eq!(round_trip(&mut io, &message).await, message);
    }
    let _ = io.get_mut().shutdown().await;
    drop(io);
    proxy.entries(1).await;

    let res = api_get(&proxy, "/sessions/active/entries/1/websocket").await;
    assert_eq!(res.status, 200, "{}{}", res.head, String::from_utf8_lossy(&res.body));
    let body: Value = serde_json::from_slice(&res.body).unwrap();
    let list = body.as_array().unwrap_or_else(|| panic!("not a list: {body}"));
    let frames = proxy.reader().ws_frames(1).unwrap();
    assert_eq!(frames.len(), 12);
    let text = |text: &str| json!({"type": "text", "text": text});
    let data = |kind: &str, bytes: &[u8]| json!({"type": kind, "data": BASE64.encode(bytes)});
    let close = json!({"type": "close", "code": 1001, "reason": BASE64.encode("going")});
    // What the site sent is the client's bytes again, so each direction has every message.
    let want = [
        ("client", text(first), "text", one.len()),
        ("server", text(first), "text", one.len()),
        ("client", text(second), "text", two.len()),
        ("server", text(second), "text", two.len()),
        ("client", data("binary", b"\x00\xff\x00"), "binary", 3),
        ("server", data("binary", b"\x00\xff\x00"), "binary", 3),
        ("client", data("ping", b"p"), "ping", 1),
        ("server", data("ping", b"p"), "ping", 1),
        ("client", close.clone(), "close", 7),
        ("server", close.clone(), "close", 7),
    ];
    assert_eq!(list.len(), want.len(), "{body}");
    for (i, (message, (side, content, opcode, length))) in list.iter().zip(&want).enumerate() {
        assert_eq!(keys(message), ["index", "side", "startedAt", "endedAt", "content", "opcode", "length", "truncated", "compressed"], "{message}");
        assert_eq!(
            (&message["index"], &message["side"], &message["content"], &message["opcode"], &message["length"], &message["truncated"], &message["compressed"]),
            (&json!(i), &json!(side), content, &json!(opcode), &json!(length), &json!(false), &json!(false)),
            "{message}"
        );
    }
    // A message's times are those of its first and of its last frame, in milliseconds.
    let frame_ms = |i: usize| unix_ms(frames[i]["t"].as_str().unwrap());
    assert_eq!((list[0]["startedAt"].as_i64(), list[0]["endedAt"].as_i64()), (Some(frame_ms(0)), Some(frame_ms(1))));
    assert_eq!((list[2]["startedAt"].as_i64(), list[2]["endedAt"].as_i64()), (Some(frame_ms(4)), Some(frame_ms(4))));

    // By its padded id and as the newest entry, like the entry itself; and the entry says
    // that it is one.
    for path in ["/sessions/active/entries/000001/websocket", "/sessions/active/entries/active/websocket"] {
        let again = api_get(&proxy, path).await;
        assert_eq!((again.status, serde_json::from_slice::<Value>(&again.body).unwrap()), (200, body.clone()), "{path}");
    }
    let entry: Value = serde_json::from_slice(&api_get(&proxy, "/sessions/active/entries/1").await.body).unwrap();
    assert_eq!(entry["isWebSocket"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn api_websocket_endpoint_of_a_plain_exchange_is_an_empty_list() {
    let origin = origin_raw_h1();
    origin.respond_with(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
    let proxy = start_proxy(|cfg| cfg.api = Some("127.0.0.1:0".parse().unwrap())).await;
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/plain"), origin.authority());
    assert_eq!(raw_exchange(proxy.addr, "GET", request.as_bytes()).await.status, 200);
    proxy.entries(1).await;

    let res = api_get(&proxy, "/sessions/active/entries/1/websocket").await;
    assert_eq!((res.status, String::from_utf8_lossy(&res.body).as_ref()), (200, "[]"), "{}", res.head);
    // An entry that is not there is still not there.
    for path in ["/sessions/active/entries/7/websocket", "/sessions/active/entries/x/websocket", "/sessions/nope/entries/1/websocket"] {
        let res = api_get(&proxy, path).await;
        assert_eq!(res.status, 404, "{path}: {}", String::from_utf8_lossy(&res.body));
    }
    let res = api_get(&proxy, "/sessions/active/entries/1/websocket/more").await;
    assert_eq!(res.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn frames_that_cannot_be_written_do_not_stop_the_connection() {
    let site = site(false, None);
    let proxy = start(&site).await;
    // Where the frames' directory would be made there is a file: nothing can be recorded.
    std::fs::write(proxy.session_dir().join("raw/ws"), b"in the way").unwrap();
    let mut io = upgraded(&proxy, &site, false).await;
    let large = frame(true, false, BINARY, &noise(200_000));
    assert!(round_trip(&mut io, &large).await == large);
    small_talk(&mut io).await;
    drop(io);
    let entries = proxy.entries(1).await;
    assert!(*site.received.lock().unwrap() == [large, frame(true, false, TEXT, b"hello"), frame(true, false, BINARY, b"\x00\xff\x00"), frame(true, false, CLOSE, b"\x03\xe8bye")].concat());
    // The exchange says what is missing; the index still has what was counted.
    let err = entries[0].json["err"].as_str().unwrap_or_default();
    assert!(err.starts_with("recording failed: raw/ws/000001.jsonl: "), "{}", entries[0].line);
    let close = index_lines(&proxy).into_iter().find(|l| l["kind"] == "ws" && l["event"] == "close").unwrap();
    assert_eq!((&close["frames_in"], &close["frames_out"], &close["code"]), (&json!(4), &json!(4), &json!(1000)));
    assert!(proxy.reader().ws_frames(1).is_err() || proxy.reader().ws_frames(1).unwrap().is_empty());
}

/// Frames that inflate to gigabytes (300 messages of 16 MiB of zeros, 5 MB on the wire):
/// the text of the exchange is written when it finishes, on the proxy's own task, and
/// lists the beginning of each message. No more than that is inflated and kept for it,
/// and whoever reads the messages afterwards holds a bounded amount too.
#[test]
fn messages_that_inflate_without_end_are_listed_and_not_held() {
    use std::io::Write as _;
    use geist_core::session::{ExchangeMeta, Outcome, Session};
    use geist_core::ws::Keep;

    let tmp = tempfile::tempdir().unwrap();
    let session = Session::create(&tmp.path().join("s")).unwrap();
    let mut x = session
        .begin(ExchangeMeta {
            client: "127.0.0.1:5000".into(),
            host: "ws.test".into(),
            method: "GET".into(),
            url: "http://ws.test/s".into(),
            proto: "HTTP/1.1".into(),
            upstream: "plain".into(),
            req_headers: vec![http1::Header::new("Upgrade", b"websocket")],
            req_headers_normalised: false,
            req_head_raw: None,
            conn: None,
            stream: None,
        })
        .unwrap();
    x.response_head(101, vec![http1::Header::new("Upgrade", b"websocket"), http1::Header::new("Sec-WebSocket-Extensions", b"permessage-deflate")]);
    let mut compress = Compress::new(Compression::best(), false);
    let one = deflated(&mut compress, &vec![0u8; 16 << 20]);
    let line = json!({"t": "2026-11-30T10:00:00.000Z", "dir": "out", "opcode": "text", "fin": true, "rsv1": true, "masked": false,
        "length": one.len(), "payload_b64": BASE64.encode(&one), "truncated": false});
    std::fs::create_dir_all(session.dir().join("raw/ws")).unwrap();
    let mut frames = std::fs::File::create(session.dir().join("raw/ws/000001.jsonl")).unwrap();
    for _ in 0..300 {
        writeln!(frames, "{line}").unwrap();
    }
    drop(frames);

    let began = std::time::Instant::now();
    x.finish(Outcome::Complete).unwrap();
    let took = began.elapsed();
    let text = std::fs::read_to_string(session.dir().join("http/000001.txt")).unwrap();
    // A line per message, and under each the beginning of its payload.
    let listed: Vec<String> = message_list(&text).into_iter().step_by(2).collect();
    assert_eq!(listed.len(), 300, "{}", &text[text.len().saturating_sub(600)..]);
    // The first ones are inflated and shown from their beginning; the list says they are cut.
    assert!(listed[0].contains(&format!("#0  text  {} bytes  (cut: 4096 bytes of it are here", one.len())), "{}", listed[0]);
    // Once 64 MiB have been inflated nothing more is: the rest is listed as it was recorded.
    assert!(listed[3].contains("(cut: 4096 bytes") && !listed[3].contains("still compressed"), "{}", listed[3]);
    assert!(listed[4].contains("still compressed") && listed[299].contains("still compressed"), "{}\n{}", listed[4], listed[299]);
    assert!(took < Duration::from_secs(20), "finishing took {took:?}: everything was inflated");

    let reader = Session::open(session.dir()).unwrap();
    let messages = reader.ws_messages(1, Keep::VIEW).unwrap();
    assert_eq!(messages.len(), 300);
    assert!(messages.iter().map(|m| m.data.len()).sum::<usize>() <= Keep::VIEW.total);
    assert!(messages.iter().all(|m| m.length == one.len() as u64));
}
