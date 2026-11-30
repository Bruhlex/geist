//! What the proxy records about a client itself: its ClientHello byte for byte, the
//! fingerprints computed from it, every HTTP/2 frame, which connection and stream each
//! exchange was, and how long each phase of an exchange took.

mod common;

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use geist_fingerprint::{ClientHello, Hello, client_hello};

use common::{connect_through, origin_raw_h1, origin_tls, read_response, start_proxy, tls_connect};

async fn eventually<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    for _ in 0..400 {
        if let Some(found) = check() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never happened: {what}");
}

/// The record of connection `id`, once `ready` holds for it.
async fn conn_record(proxy: &common::TestProxy, id: u64, ready: impl Fn(&Value) -> bool) -> Value {
    let reader = proxy.reader();
    eventually(&format!("the record of connection {id}"), || {
        let record: Value = serde_json::from_str(&reader.connection_json(id).ok()?).ok()?;
        ready(&record).then_some(record)
    })
    .await
}

fn conn_lines(proxy: &common::TestProxy) -> Vec<Value> {
    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    index.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|l| l["kind"] == "conn").collect()
}

fn parsed(stream: &[u8]) -> ClientHello {
    match client_hello(stream) {
        Hello::Complete(hello) => hello,
        other => panic!("not a whole ClientHello: {other:?}"),
    }
}

/// The handshake message as TLS records of these sizes (and one more for what is left).
fn in_records(hello: &ClientHello, sizes: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = &hello.raw[..];
    let mut sizes = sizes.iter().copied();
    while !rest.is_empty() {
        let n = sizes.next().unwrap_or(rest.len()).min(rest.len()).min(16384);
        out.push(0x16);
        out.extend_from_slice(&hello.record_version.to_be_bytes());
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
    }
    out
}

/// A TLS handshake through the proxy by a real client (rustls) whose first flight is caught
/// on its way: `deliver` is given the bytes the client wrote and returns the writes that
/// reach the proxy instead, each followed by a pause. Returns the client's stream and the
/// bytes it wrote first.
async fn handshake_via(
    proxy: &common::TestProxy,
    authority: &str,
    alpn: &[&str],
    deliver: impl FnOnce(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> (tokio_rustls::client::TlsStream<DuplexStream>, Vec<u8>) {
    let mut tcp = connect_through(proxy.addr, authority).await;
    let (client_side, mut relay) = tokio::io::duplex(256 * 1024);
    let (tell, told) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut first = Vec::new();
        while !matches!(client_hello(&first), Hello::Complete(_)) {
            let mut buf = [0u8; 8192];
            let n = relay.read(&mut buf).await.unwrap();
            assert!(n > 0, "the client closed before its ClientHello was whole");
            first.extend_from_slice(&buf[..n]);
        }
        let writes = deliver(&first);
        let _ = tell.send(first);
        for write in writes {
            tcp.write_all(&write).await.unwrap();
            tcp.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        let _ = tokio::io::copy_bidirectional(&mut relay, &mut tcp).await;
    });
    let tls = tokio::time::timeout(Duration::from_secs(10), tls_connect(client_side, &proxy.ca_pem(), "127.0.0.1", alpn))
        .await
        .expect("the handshake did not finish")
        .expect("the handshake failed");
    (tls, told.await.unwrap())
}

async fn get_over<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(io: IO, origin: &common::TlsOrigin, path: &str) -> u16 {
    let mut io = BufReader::new(io);
    io.write_all(format!("GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.authority()).as_bytes()).await.unwrap();
    read_response(&mut io, "GET").await.unwrap().status
}

/// What every capture must hold: the record has the hello's bytes and the fingerprints of
/// exactly those bytes.
fn assert_hello_recorded(record: &Value, sent: &[u8]) {
    let hello = parsed(sent);
    let recorded = &record["client_hello"];
    assert_eq!(BASE64.decode(recorded["raw"].as_str().unwrap()).unwrap(), hello.raw, "the recorded hello is not the one sent");
    assert_eq!(recorded["ja3"], hello.ja3().text.as_str());
    assert_eq!(recorded["ja3_hash"], hello.ja3().hash.as_str());
    assert_eq!(recorded["ja4"], hello.ja4().ja4.as_str());
    assert_eq!(recorded["ja4_r"], hello.ja4().ja4_r.as_str());
    assert_eq!(*recorded, hello.to_json());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_hello_is_recorded_as_sent_with_its_fingerprints_and_the_proxys_answer() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let (tls, sent) = handshake_via(&proxy, &origin.authority(), &["http/1.1"], |first| vec![first.to_vec()]).await;
    assert_eq!(get_over(tls, &origin, "/a").await, 200);

    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["conn"], 1, "{}", entries[0].line);
    assert!(entries[0].json.get("stream").is_none(), "{}", entries[0].line);
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.conn, raw.stream), (Some(1), None));
    assert!(proxy.reader().detail(1).unwrap().contains("\nconn 1  identity plain  (tls/000001.txt)\n"));

    let record = conn_record(&proxy, 1, |r| !r["end"].is_null()).await;
    assert_hello_recorded(&record, &sent);
    assert_eq!(record["client"], entries[0].json["client"]);
    assert_eq!(record["target"], origin.authority().as_str());
    assert_eq!((record["via"].as_str(), record["intercepted"].as_bool(), record["alpn"].as_str()), (Some("connect"), Some(true), Some("http/1.1")));
    // What the proxy answered: TLS 1.3 with one of its suites, and the leaf it made.
    let server = &record["server"];
    assert_eq!((server["version"].as_u64(), server["alpn"].as_str()), (Some(0x0304), Some("http/1.1")), "{server}");
    assert!(matches!(server["cipher_suite"].as_u64(), Some(0x1301..=0x1303)), "{server}");
    let leaf = BASE64.decode(server["certificate_der"][0].as_str().unwrap()).unwrap();
    assert!(leaf.len() > 200 && leaf[0] == 0x30, "not a certificate: {} bytes", leaf.len());
    assert!(record["h2"].is_null());

    // The handshake as events, and nothing after it: the request and the response went
    // over this connection and none of it is here.
    let events = proxy.reader().connection_events(1).unwrap();
    let kinds: Vec<&str> = events.iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["client_hello", "server_hello", "certificate", "finished"], "{events:#?}");
    assert_eq!(events[1]["cipher_suite"], server["cipher_suite"]);

    // One line in the index, when the handshake was done.
    let lines = conn_lines(&proxy);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["ja4"], parsed(&sent).ja4().ja4.as_str());
    assert_eq!((lines[0]["conn"].as_u64(), lines[0]["file"].as_str()), (Some(1), Some("tls/000001.txt")));
    assert!(lines[0]["h2"].is_null());
    let text = proxy.reader().connection_text(1).unwrap();
    assert!(text.contains(&format!("ja4       {}\n", parsed(&sent).ja4().ja4)), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hello_in_several_records_and_three_writes_with_pauses_is_captured_whole() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let (tls, sent) = handshake_via(&proxy, &origin.authority(), &["http/1.1"], |first| {
        // Five records, the first of one byte, and the cuts between the writes inside a
        // record header and inside a record.
        let framed = in_records(&parsed(first), &[1, 3, 50, 60]);
        assert!(framed.len() > first.len() + 15);
        vec![framed[..7].to_vec(), framed[7..90].to_vec(), framed[90..].to_vec()]
    })
    .await;
    assert_eq!(get_over(tls, &origin, "/split").await, 200);
    proxy.entries(1).await;
    let record = conn_record(&proxy, 1, |r| !r["server"].is_null()).await;
    assert_hello_recorded(&record, &sent);
    assert_eq!(record["intercepted"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hello_over_16_kb_is_captured_whole() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    // Seventy protocol names of 250 bytes: more than one TLS record can carry, as a hello
    // with post-quantum key shares and a large session ticket is.
    let mut names: Vec<String> = (0..70).map(|i| format!("{i:03}{}", "x".repeat(247))).collect();
    names.push("http/1.1".to_string());
    let alpn: Vec<&str> = names.iter().map(String::as_str).collect();
    let (tls, sent) = handshake_via(&proxy, &origin.authority(), &alpn, |first| {
        // As it left the client, in two writes that cut a record in two.
        vec![first[..9000].to_vec(), first[9000..].to_vec()]
    })
    .await;
    let hello = parsed(&sent);
    assert!(hello.raw.len() > 16 * 1024 + 1000, "the hello is only {} bytes", hello.raw.len());
    // More than one record on the wire.
    assert!(sent.len() >= hello.raw.len() + 10);
    assert_eq!(get_over(tls, &origin, "/big").await, 200);
    proxy.entries(1).await;
    let record = conn_record(&proxy, 1, |r| !r["server"].is_null()).await;
    assert_hello_recorded(&record, &sent);
    assert_eq!(record["client_hello"]["alpn"].as_array().unwrap().len(), 71);
    assert_eq!(record["alpn"], "http/1.1");
}

/// A ClientHello written out by the test: GREASE in three places, and an order of cipher
/// suites and extensions that no library would choose.
fn hand_built_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend((0u8..32).map(|i| i.wrapping_mul(7)));
    body.push(0);
    body.extend([0, 8, 0x0a, 0x0a, 0x13, 0x02, 0x13, 0x01, 0xc0, 0x2f]);
    body.extend([1, 0]);
    let sni = b"pinned.test";
    let mut exts = vec![0x1a, 0x1a, 0, 0];
    exts.extend([0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
    exts.extend([0, 0, 0, (sni.len() + 5) as u8, 0, (sni.len() + 3) as u8, 0, 0, sni.len() as u8]);
    exts.extend(sni);
    exts.extend([0, 10, 0, 8, 0, 6, 0x2a, 0x2a, 0, 29, 0, 23]);
    exts.extend([0, 11, 0, 2, 1, 0]);
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    let mut msg = vec![1, 0];
    msg.extend((body.len() as u16).to_be_bytes());
    msg.extend(body);
    let mut record = vec![0x16, 3, 1];
    record.extend((msg.len() as u16).to_be_bytes());
    record.extend(msg);
    record
}

/// A site that keeps what it is sent and answers every piece with `answer`.
async fn listening(answer: &'static [u8]) -> (std::net::SocketAddr, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let keep = got.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let keep = keep.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    keep.lock().unwrap().extend_from_slice(&buf[..n]);
                    let _ = tcp.write_all(answer).await;
                }
            });
        }
    });
    (addr, got)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passthrough_tunnel_records_the_hello_and_is_not_read() {
    let (site, got) = listening(b"\x15\x03\x03\x00\x02\x02\x28").await;
    let proxy = start_proxy(|cfg| cfg.passthrough = vec!["pinned.test".to_string()]).await;
    let hello = hand_built_hello();
    let mut tcp = connect_through(proxy.addr, &site.to_string()).await;
    // In two pieces: the name that decides is in the second.
    tcp.write_all(&hello[..30]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    tcp.write_all(&hello[30..]).await.unwrap();
    let mut answer = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(10), tcp.read_exact(&mut answer)).await.expect("nothing came back through the tunnel").unwrap();
    // The site got the hello exactly, and the client the site's own answer (an alert, not
    // a ServerHello of the proxy's).
    assert_eq!(*got.lock().unwrap(), hello);
    assert_eq!(&answer, b"\x15\x03\x03\x00\x02\x02\x28");
    drop(tcp);

    let entries = proxy.entries(1).await;
    assert_eq!((entries[0].json["kind"].as_str(), entries[0].json["reason"].as_str()), (Some("tunnel"), Some("passthrough")));
    assert_eq!(entries[0].json["conn"], 1, "{}", entries[0].line);

    let record = conn_record(&proxy, 1, |r| !r["end"].is_null()).await;
    assert_hello_recorded(&record, &hello);
    let recorded = &record["client_hello"];
    // The order is the client's, GREASE included; the fingerprints leave GREASE out.
    assert_eq!(recorded["cipher_suites"], serde_json::json!([0x0a0a, 0x1302, 0x1301, 0xc02f]));
    let extensions: Vec<u64> = recorded["extensions"].as_array().unwrap().iter().map(|e| e["id"].as_u64().unwrap()).collect();
    assert_eq!(extensions, [0x1a1a, 16, 0, 10, 11]);
    assert_eq!(recorded["ja3"], "771,4866-4865-49199,16-0-10-11,29-23,0");
    assert_eq!(recorded["sni"], "pinned.test");
    assert_eq!((record["intercepted"].as_bool(), record["via"].as_str()), (Some(false), Some("connect")));
    assert!(record["server"].is_null() && record["alpn"].is_null());
    let events = proxy.reader().connection_events(1).unwrap();
    assert_eq!(events.len(), 1, "{events:#?}");
    assert_eq!(events[0]["event"], "client_hello");
    // Its line is in the index once it has ended.
    let lines = conn_lines(&proxy);
    assert_eq!(lines.len(), 1);
    assert_eq!((lines[0]["host"].as_str(), lines[0]["ja3"].as_str()), (Some("pinned.test"), Some(parsed(&hello).ja3().hash.as_str())));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_is_not_tls_has_a_record_without_a_hello() {
    let origin = origin_raw_h1();
    let (ssh, _) = listening(b"SSH-2.0-site\r\n").await;
    let proxy = start_proxy(|_| {}).await;

    // Plain HTTP on the proxy port: two requests on one connection.
    let mut io = proxy.connect().await;
    for path in ["/a", "/b"] {
        io.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url(path), origin.authority()).as_bytes()).await.unwrap();
        assert_eq!(read_response(&mut io, "GET").await.unwrap().status, 200);
    }
    drop(io);
    let entries = proxy.entries(2).await;
    assert_eq!((entries[0].json["conn"].as_u64(), entries[1].json["conn"].as_u64()), (Some(1), Some(1)));
    let record = conn_record(&proxy, 1, |r| !r["end"].is_null()).await;
    assert!(record["client_hello"].is_null() && record["server"].is_null() && record["target"].is_null(), "{record}");
    assert_eq!((record["via"].as_str(), record["intercepted"].as_bool()), (Some("plain"), Some(true)));

    // Plain HTTP inside a tunnel.
    let mut io = BufReader::new(connect_through(proxy.addr, &origin.authority()).await);
    io.write_all(format!("GET /c HTTP/1.1\r\nHost: {}\r\n\r\n", origin.authority()).as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut io, "GET").await.unwrap().status, 200);
    drop(io);
    assert_eq!(proxy.entries(3).await[2].json["conn"], 2);
    let record = conn_record(&proxy, 2, |r| !r["end"].is_null()).await;
    assert!(record["client_hello"].is_null());
    assert_eq!((record["via"].as_str(), record["intercepted"].as_bool(), record["target"].as_str()), (Some("connect"), Some(true), Some(origin.authority().as_str())));

    // Something that is neither: tunnelled, with a record that says so.
    let mut tcp = connect_through(proxy.addr, &ssh.to_string()).await;
    tcp.write_all(b"SSH-2.0-client\r\n").await.unwrap();
    let mut banner = [0u8; 14];
    tcp.read_exact(&mut banner).await.unwrap();
    drop(tcp);
    let entries = proxy.entries(4).await;
    assert_eq!((entries[3].json["reason"].as_str(), entries[3].json["conn"].as_u64()), (Some("not tls"), Some(3)));
    let record = conn_record(&proxy, 3, |r| !r["end"].is_null()).await;
    assert!(record["client_hello"].is_null());
    assert_eq!(record["intercepted"], false);

    // No fingerprint, no line in the index; and no events.
    assert!(conn_lines(&proxy).is_empty());
    assert_eq!(proxy.reader().connections().unwrap(), [1, 2, 3]);
    assert!(proxy.reader().connection_events(1).unwrap().is_empty());
}

/// Who the client is: the test itself, which the proxy finds by the connection's addresses.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn connection_record_names_the_client_process() {
    let origin = origin_tls(&["http/1.1"]);
    let plain = origin_raw_h1();
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.api = Some("127.0.0.1:0".parse().unwrap());
    })
    .await;
    let (tls, _) = handshake_via(&proxy, &origin.authority(), &["http/1.1"], |first| vec![first.to_vec()]).await;
    assert_eq!(get_over(tls, &origin, "/a").await, 200);
    proxy.entries(1).await;

    let me = std::process::id();
    let record = conn_record(&proxy, 1, |r| !r["end"].is_null() && !r["process"].is_null()).await;
    let process = record["process"].clone();
    assert_eq!(process["pid"], me, "{process}");
    let (name, path) = (process["name"].as_str().unwrap(), process["path"].as_str().unwrap());
    assert!(!name.is_empty(), "{process}");
    assert_eq!(std::path::Path::new(path).file_name(), std::env::current_exe().unwrap().file_name(), "{process}");
    assert_eq!(process.as_object().unwrap().keys().collect::<Vec<_>>(), ["pid", "name", "path"]);
    // Beside the client's address, which is what it explains.
    let keys: Vec<&String> = record.as_object().unwrap().keys().collect();
    assert_eq!(keys[..5], ["conn", "start", "end", "client", "process"], "{keys:?}");

    // The index line waits for the answer, and there is one line all the same.
    let line = eventually("the conn line", || conn_lines(&proxy).into_iter().next()).await;
    assert_eq!(line["process"], process, "{line}");
    assert_eq!(conn_lines(&proxy).len(), 1);

    let text = proxy.reader().connection_text(1).unwrap();
    assert!(text.contains(&format!("\nprocess {name} (pid {me})  {path}\n")), "{text}");

    let api = proxy.running().api_addr().unwrap();
    let ask = |path: &'static str| async move {
        let res = common::raw_exchange(api, "GET", format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", api.port()).as_bytes()).await;
        assert_eq!(res.status, 200, "{path}: {}", String::from_utf8_lossy(&res.body));
        serde_json::from_slice::<Value>(&res.body).unwrap()
    };
    assert_eq!(ask("/connections/1").await["process"], process);
    // An entry says whose it is, as powhttp's does.
    assert_eq!(ask("/sessions/active/entries/1").await["process"], process);
    assert_eq!(ask("/sessions/active/entries").await[0]["process"], process);

    // A connection without TLS is somebody's too. It has no line in the index.
    let mut io = proxy.connect().await;
    io.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", plain.url("/b"), plain.authority()).as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut io, "GET").await.unwrap().status, 200);
    // The answer comes also when the connection has ended before it.
    drop(io);
    let record = conn_record(&proxy, 2, |r| !r["end"].is_null() && !r["process"].is_null()).await;
    assert_eq!(record["process"], process);
    assert_eq!(ask("/sessions/active/entries/2").await["process"], process);
    assert_eq!(conn_lines(&proxy).len(), 1);
}

/// A `wreq` client that is Chrome 149 to whoever looks: its ClientHello and its HTTP/2.
fn chrome_149(proxy: &common::TestProxy) -> wreq::Client {
    let profile = wreq_util::Profile::VARIANTS
        .iter()
        .copied()
        .find(|p| serde_json::to_value(p).unwrap() == "chrome_149")
        .expect("no profile chrome_149");
    let store = wreq::tls::trust::CertStore::builder().add_stack_pem_certs(proxy.ca_pem().as_bytes()).build().unwrap();
    wreq::Client::builder()
        .emulation(wreq_util::Emulation::builder().profile(profile).build())
        .proxy(wreq::Proxy::all(format!("http://{}", proxy.addr)).unwrap())
        .tls_cert_store(store)
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn exchanges_name_their_connection_and_stream_and_every_frame_is_on_record() {
    let origin = origin_tls(&["h2", "http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let chrome = chrome_149(&proxy);
    for path in ["/one", "/two"] {
        let res = chrome.get(origin.url(path)).header("x-test", "1").send().await.unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.bytes().await.unwrap().as_ref(), b"ok");
    }
    // Two requests on one HTTP/2 connection: one connection, two streams.
    let entries = proxy.entries(2).await;
    let place = |e: &geist_core::session::IndexEntry| (e.json["conn"].as_u64(), e.json["stream"].as_u64());
    assert_eq!((place(&entries[0]), place(&entries[1])), ((Some(1), Some(1)), (Some(1), Some(3))), "{entries:#?}");
    let raw = proxy.reader().raw(2).unwrap();
    assert_eq!((raw.conn, raw.stream), (Some(1), Some(3)));
    // Timed like any other exchange.
    let t = raw.timings;
    assert!(t.blocked.is_some() && t.send.is_some() && t.wait.is_some() && t.receive.is_some(), "{t:?}");
    assert!(proxy.reader().detail(2).unwrap().contains("\nconn 1  stream 3  identity mirrored  (tls/000001.txt)\n"));

    // The connection is still open, and all of this is on disk already.
    let record = conn_record(&proxy, 1, |r| !r["h2"].is_null()).await;
    assert!(record["end"].is_null(), "{record}");
    // Chrome's HTTP/2, as the profile has it.
    assert_eq!(record["h2"]["fingerprint"], "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p");
    assert_eq!(record["h2"]["settings"], serde_json::json!([[1, 65536], [2, 0], [4, 6291456], [6, 262144]]));
    assert_eq!(record["h2"]["pseudo_order"], serde_json::json!([":method", ":authority", ":scheme", ":path"]));
    // And Chrome's hello: TLS 1.3, a name, h2 first; the fingerprints are those of the bytes.
    let mut as_sent = vec![0x16, 3, 1];
    let hello = BASE64.decode(record["client_hello"]["raw"].as_str().unwrap()).unwrap();
    as_sent.extend((hello.len().min(16384) as u16).to_be_bytes());
    as_sent.extend(&hello[..hello.len().min(16384)]);
    for rest in hello[hello.len().min(16384)..].chunks(16384) {
        as_sent.extend([0x16, 3, 1]);
        as_sent.extend((rest.len() as u16).to_be_bytes());
        as_sent.extend(rest);
    }
    assert_hello_recorded(&record, &as_sent);
    let ja4 = record["client_hello"]["ja4"].as_str().unwrap();
    assert!(ja4.starts_with("t13") && ja4[..10].ends_with("h2"), "{ja4}");
    assert_eq!(record["alpn"], "h2");

    let lines = conn_lines(&proxy);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["h2"], record["h2"]["fingerprint"]);
    assert_eq!(lines[0]["ja4"], ja4);

    // The frames, in the order they were on the wire.
    let events = proxy.reader().connection_events(1).unwrap();
    let find = |what: &str, test: &dyn Fn(&Value) -> bool| events.iter().position(test).unwrap_or_else(|| panic!("no {what} in {events:#?}"));
    let is = |e: &Value, dir: &str, stream: u64, kind: &str| e["kind"] == "h2" && e["dir"] == dir && e["stream"] == stream && e["type"] == kind;
    let finished = find("end of the handshake", &|e| e["event"] == "finished");
    let settings = find("client SETTINGS", &|e| is(e, "in", 0, "SETTINGS") && e["ack"] == false);
    let request = find("request HEADERS", &|e| is(e, "in", 1, "HEADERS"));
    let response = find("response HEADERS", &|e| is(e, "out", 1, "HEADERS"));
    let data = find("response DATA", &|e| is(e, "out", 1, "DATA"));
    assert!(finished < settings && settings < request && request < response && response < data, "{events:#?}");
    assert_eq!(events[settings]["settings"], record["h2"]["settings"]);
    // The request's fields as they were sent, which is also what the exchange has.
    let fields: Vec<(String, String)> =
        events[request]["headers"].as_array().unwrap().iter().map(|pair| (pair[0].as_str().unwrap().to_string(), pair[1].as_str().unwrap().to_string())).collect();
    let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names[..4], [":method", ":authority", ":scheme", ":path"], "{names:?}");
    assert!(fields.contains(&(":path".to_string(), "/one".to_string())) && fields.contains(&("x-test".to_string(), "1".to_string())));
    let recorded: Vec<(String, String)> =
        proxy.reader().raw(1).unwrap().req_headers.iter().map(|h| (h.name.clone(), String::from_utf8(h.value.clone()).unwrap())).collect();
    assert_eq!(fields, recorded);
    assert_eq!(events[response]["headers"][0], serde_json::json!([":status", "200"]));
    assert_eq!(events[data]["length"], 2, "{}", events[data]);
    // A stream's states are among them.
    assert!(events.iter().any(|e| e["stream"] == 1 && e["state"] == "half_closed_remote"), "{events:#?}");
    assert!(events.iter().any(|e| e["stream"] == 1 && e["state"] == "closed"), "{events:#?}");
    // Bodies are in the exchanges' files, not here.
    assert!(events.iter().all(|e| e.get("data").is_none()));

    // Another client is another connection.
    let other = chrome_149(&proxy);
    assert_eq!(other.get(origin.url("/three")).send().await.unwrap().status(), 200);
    let entries = proxy.entries(3).await;
    assert_eq!(place(&entries[2]), (Some(2), Some(1)), "{}", entries[2].line);
    drop(chrome);
    conn_record(&proxy, 1, |r| !r["end"].is_null()).await;
}

/// A site that answers after `wait`: the head and half the body, and the rest after
/// `receive`.
async fn slow_site(wait: Duration, receive: Duration) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut tcp = BufReader::new(tcp);
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match tcp.read_u8().await {
                        Ok(byte) => head.push(byte),
                        Err(_) => return,
                    }
                }
                tokio::time::sleep(wait).await;
                let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst").await;
                let _ = tcp.flush().await;
                tokio::time::sleep(receive).await;
                let _ = tcp.write_all(b"-rest").await;
                let _ = tcp.flush().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn timings_tell_the_phases_apart_and_are_null_where_nothing_was_reached() {
    let site = slow_site(Duration::from_millis(400), Duration::from_millis(250)).await;
    let proxy = start_proxy(|_| {}).await;
    let mut io = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    io.write_all(format!("GET http://{site}/slow HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let res = read_response(&mut io, "GET").await.unwrap();
    assert_eq!((res.status, res.body.as_slice()), (200, &b"first-rest"[..]));
    proxy.entries(1).await;
    let t = proxy.reader().raw(1).unwrap().timings;
    let (blocked, send, wait, receive) = (t.blocked.unwrap(), t.send.unwrap(), t.wait.unwrap(), t.receive.unwrap());
    // The site's two pauses are each in their phase, and in no other: the phases do not
    // overlap, so together they are no longer than the exchange was. On a busy machine
    // the proxy sees the head late: `wait` is then longer than the site made it and
    // `receive` shorter by as much, so the bounds are on `wait` and on the two together.
    // (That each phase is its own to the millisecond is the session's unit test.)
    assert!(blocked >= 0.0 && send >= 0.0, "{t:?}");
    assert!(wait >= 400.0, "wait {wait}");
    assert!(receive >= 50.0, "receive {receive}");
    assert!(wait + receive >= 650.0, "{t:?}");
    let whole = proxy.entries(1).await[0].json["ms"].as_f64().unwrap();
    assert!(blocked + send + wait + receive <= whole + 2.0, "{t:?} in an exchange of {whole} ms");
    // No body: the request was handed over with the call.
    assert!(send < blocked + wait, "{t:?}");
    // What the upstream client does not report is not made up.
    assert_eq!((t.dns, t.connect, t.tls), (None, None, None));
    let text = proxy.reader().detail(1).unwrap();
    assert!(text.contains("\ntimings: blocked ") && text.contains(", wait ") && text.contains(", receive "), "{text}");

    // A site that is not there: asked, and nothing came.
    let nowhere = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let mut io = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    io.write_all(format!("GET http://{nowhere}/ HTTP/1.1\r\nHost: {nowhere}\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut io, "GET").await.unwrap().status, 502);
    proxy.entries(2).await;
    let t = proxy.reader().raw(2).unwrap().timings;
    assert!(t.blocked.is_some() && t.send.is_some(), "{t:?}");
    assert_eq!((t.wait, t.receive, t.dns, t.connect, t.tls), (None, None, None, None, None));

    // A request the proxy refused itself went nowhere: every phase is null.
    let mut io = BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    io.write_all(b"GET /origin-form HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    assert_eq!(read_response(&mut io, "GET").await.unwrap().status, 400);
    proxy.entries(3).await;
    assert!(proxy.reader().raw(3).unwrap().timings.is_empty());

}
