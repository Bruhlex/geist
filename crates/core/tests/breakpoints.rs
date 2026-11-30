//! Breakpoints, judged where they count: what the site has seen while a request is held
//! (nothing), what the client has seen while a response is held (nothing), what reaches
//! them after an edit, and what ends a hold nobody answers.

mod common;

use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use geist_core::rules::body::EDIT_CAP;
use geist_core::rules::{Edit, Held, MAX_HELD, Phase};
use geist_core::{Config, Control, Proxy};

/// A proxy whose rule file holds `rules`, with breakpoints that wait `timeout` (the
/// default when `None`).
async fn proxy_with(rules: Value, timeout: Option<Duration>, configure: impl FnOnce(&mut Config)) -> TestProxy {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path());
    configure(&mut cfg);
    let file = tmp.path().join("rules.json");
    std::fs::write(&file, rules.to_string()).unwrap();
    cfg.rules = Some(file);
    cfg.breakpoint_timeout = timeout;
    let running = Proxy::start(cfg).await.unwrap();
    TestProxy { addr: running.http_addr(), running: Some(running), tmp }
}

/// A rule file with these breakpoints.
fn breakpoints(list: Value) -> Value {
    json!({"version": 1, "breakpoints": list})
}

/// Holds requests whose path has `bp` in it at the request, and those with `rp` at the
/// response.
fn both_kinds() -> Value {
    breakpoints(json!([{"match": {"path": "*bp*"}, "request": true, "response": false}, {"match": {"path": "*rp*"}, "request": false, "response": true}]))
}

/// What is held once exactly `n` exchanges are.
async fn held(proxy: &TestProxy, n: usize) -> Vec<Held> {
    for _ in 0..400 {
        let list = proxy.running().held();
        if list.len() == n {
            return list;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{} exchanges are held, not {n}: {:#?}", proxy.running().held().len(), proxy.running().held());
}

fn edit(json: Value) -> Option<Edit> {
    Some(Edit::from_json(&json).unwrap())
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The index's lines about breakpoints, as written.
fn breakpoint_lines(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("index.jsonl")).unwrap().lines().filter(|line| line.contains("\"kind\":\"breakpoint\"")).map(str::to_string).collect()
}

fn lines_of(headers: &[geist_core::http1::Header]) -> Vec<String> {
    headers.iter().map(|h| format!("{}: {}", h.name, String::from_utf8_lossy(&h.value))).collect()
}

fn file(proxy: &TestProxy, name: &str) -> Option<Vec<u8>> {
    std::fs::read(proxy.session_dir().join(name)).ok()
}

fn noted(proxy: &TestProxy, seq: u64, words: &[&str]) -> bool {
    proxy.reader().raw(seq).unwrap().notes.iter().any(|note| words.iter().all(|word| note.contains(word)))
}

/// Nothing comes from the proxy on this connection for a while.
async fn silent<R: AsyncBufRead + Unpin>(io: &mut R) {
    let got = tokio::time::timeout(Duration::from_millis(150), io.fill_buf()).await;
    assert!(got.is_err(), "the client was sent something while its exchange was held: {:?}", got.map(|read| read.map(|bytes| String::from_utf8_lossy(bytes).into_owned())));
}

/// A request written to the proxy on a connection of its own; the answer is read later.
async fn begin(proxy: &TestProxy, request: impl AsRef<[u8]>) -> BufReader<tokio::net::TcpStream> {
    let mut io = proxy.connect().await;
    io.write_all(request.as_ref()).await.unwrap();
    io
}

async fn answer(io: &mut BufReader<tokio::net::TcpStream>, method: &str) -> RawResponse {
    tokio::time::timeout(Duration::from_secs(20), read_response(io, method)).await.expect("no response in 20 s").unwrap()
}

fn get(origin: &RawOrigin, path: &str) -> String {
    format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url(path), origin.authority())
}

fn post(origin: &RawOrigin, path: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut request = format!("POST {} HTTP/1.1\r\nHost: {}\r\n{extra}Content-Length: {}\r\n\r\n", origin.url(path), origin.authority(), body.len()).into_bytes();
    request.extend_from_slice(body);
    request
}

fn gzip(text: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

fn chunked(body: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in body.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn response_of(lines: &[&str], body: &[u8]) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\n".to_vec();
    for line in lines {
        out.extend_from_slice(format!("{line}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// An HTTP/2 connection through the proxy to `origin`, made by hand so that it is one.
async fn h2_to(proxy: &TestProxy, origin: &TlsOrigin) -> h2::client::SendRequest<Bytes> {
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    let (send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    send
}

/// A response over HTTP/2 with what ended it: status, headers, body, trailers.
type H2Full = (u16, Vec<(String, String)>, Vec<u8>, Vec<(String, String)>);

/// One request over HTTP/2, sent and read to its end.
async fn h2_send(send: h2::client::SendRequest<Bytes>, method: &str, url: String, headers: Vec<(&'static str, String)>, body: Option<Vec<u8>>) -> Result<H2Full, h2::Error> {
    let mut request = http::Request::builder().method(method).uri(url);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let mut send = send.ready().await?;
    let (response, mut stream) = send.send_request(request.body(()).unwrap(), body.is_none())?;
    if let Some(body) = body {
        let mut left = Bytes::from(body);
        while !left.is_empty() {
            stream.reserve_capacity(left.len());
            match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await {
                Some(Ok(n)) if n > 0 => stream.send_data(left.split_to(n.min(left.len())), false)?,
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => break,
            }
        }
        stream.send_data(Bytes::new(), true)?;
    }
    let response = tokio::time::timeout(Duration::from_secs(60), response).await.expect("no answer over HTTP/2 in 60 s")?;
    let status = response.status().as_u16();
    let lines = |map: &http::HeaderMap| map.iter().map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect::<Vec<_>>();
    let headers = lines(response.headers());
    let mut recv = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        let _ = recv.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
    }
    let trailers = recv.trailers().await?.map(|map| lines(&map)).unwrap_or_default();
    Ok((status, headers, body, trailers))
}

fn value_of<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_breakpoint_holds_until_resumed_and_the_site_sees_nothing_before() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let proxy = proxy_with(breakpoints(json!([{"match": {"path": "*bp*"}}])), None, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let auth = origin.authority();

    // HTTP/1: the request is read, body and all, and then nothing happens.
    let mut io = begin(&proxy, post(&origin, "/bp/a?x=1", "X-One: 1\r\n", b"payload")).await;
    let list = held(&proxy, 1).await;
    let one = &list[0];
    assert_eq!((one.id, one.seq, one.phase, one.rule.as_str()), (1, 1, Phase::Request, "breakpoints#0"));
    assert_eq!((one.head.method.as_str(), one.head.url.as_str(), one.head.status), ("POST", origin.url("/bp/a?x=1").as_str(), None));
    assert_eq!(lines_of(&one.head.headers), [format!("Host: {auth}"), "X-One: 1".into(), "Content-Length: 7".into()]);
    assert_eq!((one.body.as_deref(), one.body_too_large, one.decoded_from), (Some(&b"payload"[..]), false, None));
    silent(&mut io).await;
    assert_eq!((origin.connections(), origin.seen().len()), (0, 0), "the site saw something of a request that is held");
    // What no breakpoint is for passes meanwhile.
    assert_eq!(raw_exchange(proxy.addr, "GET", get(&origin, "/free").as_bytes()).await.status, 200);
    assert_eq!(origin.seen().iter().map(|seen| seen.target.as_str()).collect::<Vec<_>>(), ["/free"]);
    assert_eq!(proxy.running().held().len(), 1);

    proxy.running().resume_held(1, None).unwrap();
    assert_eq!(answer(&mut io, "POST").await.status, 200);
    let seen = &origin.seen()[1];
    assert_eq!((seen.target.as_str(), seen.body.as_slice()), ("/bp/a?x=1", &b"payload"[..]));
    assert_eq!(seen.lines(), [format!("Host: {auth}"), "X-One: 1".into(), "Content-Length: 7".into()], "resumed as it was: the request the client sent");
    assert!(proxy.running().held().is_empty());
    proxy.entries(2).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.rules.as_slice(), raw.outcome.as_str(), &raw.sent), (&["breakpoints#0".to_string()][..], "complete", &None));
    assert!(noted(&proxy, 1, &["breakpoints#0", "held at the request", "resumed unchanged"]), "{:?}", raw.notes);
    assert!(proxy.reader().raw(2).unwrap().rules.is_empty());

    // HTTP/2: the same.
    let send = h2_to(&proxy, &tls).await;
    let waiting = tokio::spawn(h2_send(send.clone(), "POST", tls.url("/echo-bp"), vec![("x-one", "1".to_string())], Some(b"over h2".to_vec())));
    let list = held(&proxy, 1).await;
    let two = &list[0];
    assert_eq!((two.id, two.seq, two.phase, two.head.method.as_str(), two.head.url.as_str()), (2, 3, Phase::Request, "POST", tls.url("/echo-bp").as_str()));
    assert_eq!(lines_of(&two.head.headers)[0], ":method: POST");
    assert!(lines_of(&two.head.headers).contains(&"x-one: 1".to_string()));
    assert_eq!(two.body.as_deref(), Some(&b"over h2"[..]));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!waiting.is_finished() && tls.seen().is_empty() && tls.connections() <= 1, "the site saw something of a stream that is held");
    proxy.running().resume_held(2, None).unwrap();
    let (status, _, body, _) = waiting.await.unwrap().unwrap();
    assert_eq!((status, body.as_slice(), tls.seen()[0].target.as_str()), (200, &b"over h2"[..], "/echo-bp"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_at_the_request_reaches_the_site() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let proxy = proxy_with(breakpoints(json!([{"match": {"path": "*bp*"}}])), None, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let auth = origin.authority();

    // Everything at once: method, URL, the lines of the head, the body.
    let mut io = begin(&proxy, post(&origin, "/bp/form?a=1", "Content-Type: application/x-www-form-urlencoded\r\n", b"name=old")).await;
    held(&proxy, 1).await;
    let moved = origin.url("/moved?b=2");
    proxy.running().resume_held(1, edit(json!({"method": "PUT", "url": moved, "headers": [["Host", auth], ["X-Edited", "yes"], ["Content-Type", "text/plain"]], "body_b64": b64(b"name=new and longer")}))).unwrap();
    assert_eq!(answer(&mut io, "POST").await.status, 200);
    let seen = &origin.seen()[0];
    assert_eq!((seen.method.as_str(), seen.target.as_str(), seen.body.as_slice()), ("PUT", "/moved?b=2", &b"name=new and longer"[..]));
    // The head as it was given, and a length that is true of the new body.
    assert_eq!(seen.lines(), [format!("Host: {auth}"), "X-Edited: yes".into(), "Content-Type: text/plain".into(), "Content-Length: 19".into()]);
    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.method.as_str(), raw.url.as_str(), raw.rules.as_slice()), ("POST", origin.url("/bp/form?a=1").as_str(), &["breakpoints#0".to_string()][..]), "the record keeps what the client sent");
    let sent = raw.sent.as_ref().expect("what left differs from what the client sent");
    assert_eq!((sent.method.as_str(), sent.url.as_str(), lines_of(&sent.headers)), ("PUT", moved.as_str(), seen.lines()));
    assert_eq!((file(&proxy, "raw/000001.req").as_deref(), file(&proxy, "raw/000001.req.sent.bin").as_deref()), (Some(&b"name=old"[..]), Some(&b"name=new and longer"[..])));
    assert!(noted(&proxy, 1, &["breakpoints#0", "held at the request", "resumed with changes", "method", "URL", "headers", "body"]), "{:?}", raw.notes);
    let text = proxy.reader().detail(1).unwrap();
    assert!(text.contains("\n>>> REQUEST AS SENT (") && text.contains(&format!("\nPUT {moved}\n")) && text.contains("\nname=new and longer\n"), "{text}");

    // The body alone: the head stays as it was, but for the length.
    let mut io = begin(&proxy, post(&origin, "/bp/body", "X-Kept: 1\r\n", b"12345")).await;
    held(&proxy, 1).await;
    proxy.running().resume_held(2, edit(json!({"body_b64": b64(b"a much longer body")}))).unwrap();
    assert_eq!(answer(&mut io, "POST").await.status, 200);
    let seen = &origin.seen()[1];
    assert_eq!((seen.lines(), seen.body.as_slice()), (vec![format!("Host: {auth}"), "X-Kept: 1".to_string(), "Content-Length: 18".to_string()], &b"a much longer body"[..]));

    // A compressed body is shown decoded, and what is put in its place is sent as it is.
    let zipped = gzip(b"zipped text");
    let mut io = begin(&proxy, post(&origin, "/bp/gzip", "Content-Encoding: gzip\r\n", &zipped)).await;
    let list = held(&proxy, 1).await;
    assert_eq!((list[0].body.as_deref(), list[0].decoded_from), (Some(&b"zipped text"[..]), Some("gzip")));
    proxy.running().resume_held(3, edit(json!({"body_b64": b64(b"plain text now")}))).unwrap();
    assert_eq!(answer(&mut io, "POST").await.status, 200);
    let seen = &origin.seen()[2];
    assert_eq!((seen.lines(), seen.body.as_slice()), (vec![format!("Host: {auth}"), "Content-Length: 14".to_string()], &b"plain text now"[..]));
    proxy.entries(3).await;
    assert!(noted(&proxy, 3, &["breakpoints#0", "gzip", "not compressed again"]), "{:?}", proxy.reader().raw(3).unwrap().notes);
    // With only the head changed, it goes on compressed as it came.
    let mut io = begin(&proxy, post(&origin, "/bp/gzip", "Content-Encoding: gzip\r\n", &zipped)).await;
    held(&proxy, 1).await;
    proxy.running().resume_held(4, edit(json!({"headers": [["Host", auth], ["Content-Encoding", "gzip"], ["X-New", "1"], ["Content-Length", zipped.len().to_string()]]}))).unwrap();
    assert_eq!(answer(&mut io, "POST").await.status, 200);
    let seen = &origin.seen()[3];
    assert_eq!((seen.header("content-encoding"), seen.header("x-new"), &seen.body), (Some(&b"gzip"[..]), Some(&b"1"[..]), &zipped));

    // A request without a body can be given one.
    let mut io = begin(&proxy, get(&origin, "/bp/get")).await;
    let list = held(&proxy, 1).await;
    assert_eq!(list[0].body, None);
    proxy.running().resume_held(5, edit(json!({"method": "POST", "body_b64": b64(b"made up")}))).unwrap();
    assert_eq!(answer(&mut io, "GET").await.status, 200);
    let seen = &origin.seen()[4];
    assert_eq!((seen.method.as_str(), seen.body.as_slice(), seen.header("content-length")), ("POST", &b"made up"[..], Some(&b"7"[..])));

    // An edit that cannot be made is refused, and the exchange stays held.
    let mut io = begin(&proxy, get(&origin, "/bp/wrong")).await;
    held(&proxy, 1).await;
    let refused = proxy.running().resume_held(6, edit(json!({"status": 500}))).unwrap_err();
    assert!(refused.contains("no status") && refused.contains("still held"), "{refused}");
    let refused = proxy.running().resume_held(6, edit(json!({"url": "/not-absolute"}))).unwrap_err();
    assert!(refused.contains("URL"), "{refused}");
    assert_eq!((proxy.running().held().len(), origin.seen().len()), (1, 5));
    proxy.running().resume_held(6, None).unwrap();
    assert_eq!(answer(&mut io, "GET").await.status, 200);

    // HTTP/2: the URL as the site reads it, `:path` as the record says it left.
    let send = h2_to(&proxy, &tls).await;
    let waiting = tokio::spawn(h2_send(send.clone(), "GET", tls.url("/bp/h2?x=1"), vec![("x-one", "1".to_string())], None));
    let list = held(&proxy, 1).await;
    let mut lines: Vec<Value> = list[0].head.headers.iter().map(|h| json!([h.name, String::from_utf8_lossy(&h.value)])).collect();
    lines.push(json!(["x-added", "by hand"]));
    proxy.running().resume_held(list[0].id, edit(json!({"url": tls.url("/elsewhere?y=2"), "headers": lines}))).unwrap();
    assert_eq!(waiting.await.unwrap().unwrap().0, 200);
    let seen = &tls.seen()[0];
    assert_eq!((seen.target.as_str(), seen.header("x-added"), seen.header("x-one")), ("/elsewhere?y=2", Some(&b"by hand"[..]), Some(&b"1"[..])));
    proxy.entries(7).await;
    let raw = proxy.reader().raw(7).unwrap();
    let sent = raw.sent.as_ref().unwrap();
    assert!(sent.url == tls.url("/elsewhere?y=2") && lines_of(&sent.headers).contains(&":path: /elsewhere?y=2".to_string()), "{sent:?}");
    assert!(lines_of(&raw.req_headers).contains(&":path: /bp/h2?x=1".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_at_the_response_reaches_the_client() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let rules = breakpoints(json!([{"match": {"path": "*rp*"}, "request": false, "response": true}]));
    let proxy = proxy_with(rules, None, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let zipped = gzip(b"hello from the site");
    origin.respond_with(response_of(&["Content-Type: text/html", "Content-Encoding: gzip", "Transfer-Encoding: chunked", "X-Site: 1"], &chunked(&zipped, 5)));

    // Status, head and body at once. The site has answered; the client has nothing yet,
    // not a status line.
    let mut io = begin(&proxy, get(&origin, "/rp/page")).await;
    let list = held(&proxy, 1).await;
    let one = &list[0];
    assert_eq!((one.id, one.seq, one.phase, one.head.status, one.head.method.as_str(), one.head.url.as_str()), (1, 1, Phase::Response, Some(200), "GET", origin.url("/rp/page").as_str()));
    assert!(lines_of(&one.head.headers).contains(&"content-encoding: gzip".to_string()) && lines_of(&one.head.headers).contains(&"x-site: 1".to_string()), "{:?}", one.head.headers);
    assert_eq!((one.body.as_deref(), one.decoded_from, one.body_too_large), (Some(&b"hello from the site"[..]), Some("gzip"), false));
    assert_eq!(origin.seen().len(), 1);
    silent(&mut io).await;
    proxy.running().resume_held(1, edit(json!({"status": 404, "headers": [["content-type", "text/plain"], ["x-edited", "1"]], "body_b64": b64(b"changed by hand")}))).unwrap();
    let res = answer(&mut io, "GET").await;
    assert!(res.head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{}", res.head);
    assert_eq!(lines_of(&res.headers), ["content-type: text/plain", "x-edited: 1", "content-length: 15"]);
    assert_eq!(res.body, b"changed by hand");
    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.status, raw.rules.as_slice()), (200, &["breakpoints#0".to_string()][..]), "the record keeps what the site sent");
    let delivered = raw.delivered.as_ref().expect("what was delivered differs from what the site sent");
    assert_eq!((delivered.status, lines_of(&delivered.headers)), (404, lines_of(&res.headers)));
    assert_eq!((file(&proxy, "raw/000001.res"), file(&proxy, "raw/000001.res.delivered.bin").as_deref()), (Some(zipped.clone()), Some(&b"changed by hand"[..])));
    assert!(noted(&proxy, 1, &["breakpoints#0", "held at the response", "resumed with changes", "status", "headers", "body"]), "{:?}", raw.notes);

    // The status alone: the body goes on as it came, under its coding, framed as before.
    let mut io = begin(&proxy, get(&origin, "/rp/status")).await;
    held(&proxy, 1).await;
    proxy.running().resume_held(2, edit(json!({"status": 201}))).unwrap();
    let res = answer(&mut io, "GET").await;
    assert_eq!((res.status, res.header("content-encoding").as_deref(), res.header("transfer-encoding").as_deref(), &res.body), (201, Some("gzip"), Some("chunked"), &zipped));
    // The head alone: likewise, and the message says how long the body is.
    let mut io = begin(&proxy, get(&origin, "/rp/head")).await;
    let list = held(&proxy, 1).await;
    let mut lines: Vec<Value> = list[0].head.headers.iter().filter(|h| h.name != "x-site").map(|h| json!([h.name, String::from_utf8_lossy(&h.value)])).collect();
    lines.push(json!(["x-by", "hand"]));
    proxy.running().resume_held(3, edit(json!({"headers": lines}))).unwrap();
    let res = answer(&mut io, "GET").await;
    assert_eq!((res.status, res.header("x-site"), res.header("x-by").as_deref(), res.header("content-encoding").as_deref()), (200, None, Some("hand"), Some("gzip")));
    assert_eq!((res.header("content-length"), res.header("transfer-encoding"), &res.body), (Some(zipped.len().to_string()), None, &zipped));

    // The answer to a HEAD has no body, and cannot be given one.
    origin.respond_with(&b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"[..]);
    let mut io = begin(&proxy, format!("HEAD {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/rp/none"), origin.authority())).await;
    let list = held(&proxy, 1).await;
    assert_eq!((list[0].body.as_deref(), list[0].body_too_large), (None, false));
    let refused = proxy.running().resume_held(4, edit(json!({"body_b64": b64(b"a body")}))).unwrap_err();
    assert!(refused.contains("no body") && proxy.running().held().len() == 1, "{refused}");
    proxy.running().resume_held(4, edit(json!({"status": 203}))).unwrap();
    let res = answer(&mut io, "HEAD").await;
    assert_eq!((res.status, res.header("content-length").as_deref(), res.body.len()), (203, Some("1234"), 0));

    // HTTP/2: DATA frames of the new body, and the trailers the site ended with after them.
    let send = h2_to(&proxy, &tls).await;
    let waiting = tokio::spawn(h2_send(send.clone(), "GET", tls.url("/trailers-rp"), vec![], None));
    let list = held(&proxy, 1).await;
    assert_eq!((list[0].phase, list[0].head.status, list[0].body.as_deref()), (Phase::Response, Some(200), Some(&b"ok"[..])));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiting.is_finished() && tls.seen().len() == 1);
    proxy.running().resume_held(list[0].id, edit(json!({"status": 202, "body_b64": b64(b"over http/2, changed")}))).unwrap();
    let (status, headers, body, trailers) = waiting.await.unwrap().unwrap();
    assert_eq!((status, body.as_slice(), value_of(&headers, "content-type")), (202, &b"over http/2, changed"[..], Some("text/plain")));
    assert_eq!(value_of(&trailers, "grpc-status"), Some("0"));
}

#[tokio::test(flavor = "multi_thread")]
async fn abort_closes_the_exchange_with_a_recorded_reason() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let proxy = proxy_with(both_kinds(), None, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;

    // At the request: the site never hears of it, the client's connection ends unanswered.
    let mut io = begin(&proxy, post(&origin, "/bp/a", "", b"secret")).await;
    held(&proxy, 1).await;
    assert!(proxy.running().abort_held(1) && !proxy.running().abort_held(1));
    assert_eq!(read_to_close(&mut io).await, b"");
    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.outcome.as_str(), raw.status, raw.rules.as_slice()), ("failed", 0, &["breakpoints#0".to_string()][..]));
    let error = raw.error.unwrap();
    assert!(error.contains("aborted") && error.contains("breakpoints#0") && error.contains("request") && error.contains("nothing was sent to the site"), "{error}");
    assert_eq!((origin.connections(), origin.seen().len()), (0, 0));

    // At the response: the site has answered, the client gets none of it.
    let mut io = begin(&proxy, get(&origin, "/rp/b")).await;
    held(&proxy, 1).await;
    assert!(proxy.running().abort_held(2));
    assert_eq!(read_to_close(&mut io).await, b"");
    proxy.entries(2).await;
    let raw = proxy.reader().raw(2).unwrap();
    assert_eq!((raw.outcome.as_str(), raw.status, origin.seen().len()), ("failed", 200, 1));
    let error = raw.error.unwrap();
    assert!(error.contains("aborted") && error.contains("breakpoints#1") && error.contains("response") && error.contains("nothing of it was delivered"), "{error}");
    assert_eq!(file(&proxy, "raw/000002.res").as_deref(), Some(&b"ok"[..]), "what the site sent is on record");

    // HTTP/2: the stream is reset, the connection and its other streams go on.
    let send = h2_to(&proxy, &tls).await;
    let waiting = tokio::spawn(h2_send(send.clone(), "GET", tls.url("/bp/c"), vec![], None));
    let list = held(&proxy, 1).await;
    assert!(proxy.running().abort_held(list[0].id));
    let reset = waiting.await.unwrap().expect_err("an aborted stream was answered");
    assert!(reset.is_reset(), "{reset:?}");
    assert_eq!(h2_send(send.clone(), "GET", tls.url("/free"), vec![], None).await.unwrap().0, 200);
    assert_eq!(tls.seen().iter().map(|seen| seen.target.as_str()).collect::<Vec<_>>(), ["/free"]);

    let lines = breakpoint_lines(&proxy.session_dir());
    assert_eq!(lines.iter().filter(|line| line.ends_with("\"event\":\"aborted\"}")).count(), 3, "{lines:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unanswered_breakpoint_resumes_after_the_timeout() {
    let origin = origin_raw_h1();
    let proxy = proxy_with(both_kinds(), Some(Duration::from_millis(400)), |_| {}).await;

    for (path, phase, at) in [("/bp/slow", "request", 0usize), ("/rp/slow", "response", 1)] {
        let began = Instant::now();
        let mut io = begin(&proxy, post(&origin, path, "X-One: 1\r\n", b"as it was")).await;
        // It is held, for as long as nobody answers.
        let list = held(&proxy, 1).await;
        assert_eq!(list[0].phase.as_str(), phase);
        let res = answer(&mut io, "POST").await;
        let took = began.elapsed();
        assert!(took >= Duration::from_millis(400) && took < Duration::from_secs(10), "{path}: answered after {took:?}");
        // Unchanged, both ways.
        assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]));
        let seen = &origin.seen()[at];
        assert_eq!((seen.lines(), seen.body.as_slice()), (vec![format!("Host: {}", origin.authority()), "X-One: 1".to_string(), "Content-Length: 9".to_string()], &b"as it was"[..]));
        assert!(proxy.running().held().is_empty());
        proxy.entries(at + 1).await;
        let raw = proxy.reader().raw(at as u64 + 1).unwrap();
        assert!(noted(&proxy, at as u64 + 1, &["held at the", phase, "nobody answered", "resumed unchanged"]), "{path}: {:?}", raw.notes);
        assert!(raw.outcome == "complete" && raw.sent.is_none() && raw.delivered.is_none(), "{path}: {raw:?}");
        // Too late: there is nothing to resume.
        let late = proxy.running().resume_held(list[0].id, None).unwrap_err();
        assert!(late.contains("nothing is held"), "{late}");
    }
    let lines = breakpoint_lines(&proxy.session_dir());
    assert_eq!(
        lines,
        [
            r#"{"kind":"breakpoint","seq":1,"id":1,"phase":"request","event":"hit"}"#,
            r#"{"kind":"breakpoint","seq":1,"id":1,"phase":"request","event":"timeout"}"#,
            r#"{"kind":"breakpoint","seq":2,"id":2,"phase":"response","event":"hit"}"#,
            r#"{"kind":"breakpoint","seq":2,"id":2,"phase":"response","event":"timeout"}"#,
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_releases_held_exchanges() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let mut proxy = proxy_with(both_kinds(), None, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let mut at_request = begin(&proxy, post(&origin, "/bp/a", "", b"x")).await;
    held(&proxy, 1).await;
    let mut at_response = begin(&proxy, get(&origin, "/rp/b")).await;
    held(&proxy, 2).await;
    let send = h2_to(&proxy, &tls).await;
    let stream = tokio::spawn(h2_send(send.clone(), "GET", tls.url("/bp/c"), vec![], None));
    held(&proxy, 3).await;
    let dir = proxy.session_dir();

    // The stop does not wait for anybody to answer a breakpoint.
    let began = Instant::now();
    let running = proxy.running.take().unwrap();
    tokio::time::timeout(Duration::from_secs(5), running.stop()).await.expect("the stop waited for a held exchange");
    assert!(began.elapsed() < Duration::from_secs(3), "the stop took {:?}", began.elapsed());

    // Every hold has its end in the index: released, as it was.
    let lines = breakpoint_lines(&dir);
    for id in 1..=3 {
        let of_id: Vec<&String> = lines.iter().filter(|line| line.contains(&format!("\"id\":{id},"))).collect();
        assert!(of_id.len() == 2 && of_id[0].ends_with("\"event\":\"hit\"}") && of_id[1].ends_with("\"event\":\"resumed\"}"), "{id}: {lines:#?}");
    }
    // The clients are let go of, and every exchange is in the session, ended.
    read_to_close(&mut at_request).await;
    read_to_close(&mut at_response).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), stream).await.expect("the held stream's client was never let go of");
    let entries = geist_core::session::Session::open(&dir).unwrap().entries().unwrap();
    let ended: Vec<u64> = entries.iter().filter(|e| e.kind == "http" && e.json.get("unfinished").is_none()).map(|e| e.seq).collect();
    assert_eq!(ended, [1, 2, 3], "{entries:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn more_than_max_held_pass_through_with_a_note() {
    use geist_core::replay::{ComposeRequest, ReplayIdentity};
    let origin = origin_raw_h1();
    let proxy = proxy_with(breakpoints(json!([{"match": {"path": "*bp*"}}])), None, |_| {}).await;
    // As many as are held at once, without a client connection each: the proxy's own.
    for n in 0..MAX_HELD {
        let request = ComposeRequest { method: "GET".into(), url: origin.url(&format!("/bp/{n}")), headers: vec![geist_core::http1::Header::new("Host", origin.authority().as_bytes())], body: Vec::new(), proto: None };
        proxy.running().compose(request, ReplayIdentity::Plain).await.unwrap();
    }
    let list = held(&proxy, MAX_HELD).await;
    assert!(origin.seen().is_empty());

    // One more matches the breakpoint and is not held: it passes as it is, and says so.
    let began = Instant::now();
    let res = raw_exchange(proxy.addr, "GET", get(&origin, "/bp/over").as_bytes()).await;
    assert!(res.status == 200 && began.elapsed() < Duration::from_secs(5));
    assert_eq!(origin.seen().iter().map(|seen| seen.target.as_str()).collect::<Vec<_>>(), ["/bp/over"]);
    assert_eq!(proxy.running().held().len(), MAX_HELD);
    proxy.entries(1).await;
    let over = MAX_HELD as u64 + 1;
    let raw = proxy.reader().raw(over).unwrap();
    assert!(noted(&proxy, over, &["breakpoints#0", "not held", &MAX_HELD.to_string(), "passed as it was"]), "{:?}", raw.notes);
    assert!(raw.rules.is_empty() && raw.outcome == "complete", "{raw:?}");
    assert!(!breakpoint_lines(&proxy.session_dir()).iter().any(|line| line.contains(&format!("\"seq\":{over},"))));

    // The held ones are all still there, and go on when they are told to.
    for one in &list {
        proxy.running().resume_held(one.id, None).unwrap();
    }
    proxy.entries(MAX_HELD + 1).await;
    assert_eq!(origin.seen().len(), MAX_HELD + 1);
    // With room again, the next one is held.
    let mut io = begin(&proxy, get(&origin, "/bp/again")).await;
    let list = held(&proxy, 1).await;
    proxy.running().resume_held(list[0].id, None).unwrap();
    assert_eq!(answer(&mut io, "GET").await.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn other_streams_of_the_same_http2_connection_keep_flowing_while_one_is_held() {
    let tls = origin_tls(&["h2"]);
    let proxy = proxy_with(both_kinds(), None, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let send = h2_to(&proxy, &tls).await;
    // A body larger than the connection's whole window, there and back, on a stream of
    // its own: it only passes when window keeps being given back.
    let flows = |what: &'static str| {
        let (send, url, body) = (send.clone(), tls.url("/echo"), noise(1_500_000));
        async move {
            let sent = h2_send(send, "POST", url, vec![], Some(body.clone()));
            let (status, _, echoed, _) = tokio::time::timeout(Duration::from_secs(30), sent).await.unwrap_or_else(|_| panic!("{what}: the connection stalled")).unwrap();
            assert!(status == 200 && echoed == body, "{what}: {status}, {} bytes", echoed.len());
        }
    };
    flows("before anything is held").await;

    // One stream held at its request, one at its response.
    let at_request = tokio::spawn(h2_send(send.clone(), "POST", tls.url("/echo-bp"), vec![], Some(b"held at the request".to_vec())));
    held(&proxy, 1).await;
    flows("with a stream held at its request").await;
    let at_response = tokio::spawn(h2_send(send.clone(), "GET", tls.url("/rp"), vec![], None));
    held(&proxy, 2).await;
    flows("with a stream held at its response").await;

    // Four streams held with request bodies too large to be taken whole: what the client
    // goes on sending for them fills their stream windows — four of which are the
    // connection's — and must not be counted against the connection while they wait.
    let big = noise(EDIT_CAP + 300_000);
    let large: Vec<_> = (0..4).map(|n| tokio::spawn(h2_send(send.clone(), "POST", tls.url(&format!("/echo-bp-large-{n}")), vec![], Some(big.clone())))).collect();
    let list = held(&proxy, 6).await;
    assert_eq!(list.iter().filter(|one| one.body_too_large && one.body.is_none()).count(), 4, "{:?}", list.iter().map(|one| (one.seq, one.body_too_large)).collect::<Vec<_>>());
    tokio::time::sleep(Duration::from_millis(300)).await;
    flows("with four streams held whose bodies are still coming").await;
    flows("and again").await;
    assert!(!at_request.is_finished() && !at_response.is_finished() && large.iter().all(|task| !task.is_finished()));
    assert_eq!(proxy.running().held().len(), 6);

    // Everything held goes on when it is told to, whole.
    for one in &list {
        proxy.running().resume_held(one.id, None).unwrap();
    }
    assert_eq!(at_request.await.unwrap().unwrap().2, b"held at the request");
    assert_eq!(at_response.await.unwrap().unwrap().2, b"ok");
    for task in large {
        let (status, _, echoed, _) = tokio::time::timeout(Duration::from_secs(60), task).await.expect("a large held stream never finished").unwrap().unwrap();
        assert!(status == 200 && echoed == big, "{status}, {} bytes", echoed.len());
    }
    flows("after everything was resumed").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn index_has_hit_and_resumed_lines() {
    let origin = origin_raw_h1();
    let rules = breakpoints(json!([{"match": {"path": "*bp*"}, "request": true, "response": true}]));
    let proxy = proxy_with(rules, None, |_| {}).await;
    // One exchange, held twice: at its request, resumed as it is; at its response, changed.
    let mut io = begin(&proxy, get(&origin, "/bp/twice")).await;
    assert_eq!(held(&proxy, 1).await[0].phase, Phase::Request);
    proxy.running().resume_held(1, None).unwrap();
    for _ in 0..200 {
        if proxy.running().held().first().is_some_and(|one| one.id == 2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(held(&proxy, 1).await[0].phase, Phase::Response);
    proxy.running().resume_held(2, edit(json!({"status": 202}))).unwrap();
    assert_eq!(answer(&mut io, "GET").await.status, 202);
    proxy.entries(1).await;

    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    let about: Vec<&str> = index.lines().filter(|line| line.contains("\"seq\":1,")).collect();
    assert!(about[0].contains("\"kind\":\"begin\"") && about[5].contains("\"kind\":\"http\"") && about[5].contains("\"rules\":[\"breakpoints#0\"]"), "{about:#?}");
    assert_eq!(
        about[1..5],
        [
            r#"{"kind":"breakpoint","seq":1,"id":1,"phase":"request","event":"hit"}"#,
            r#"{"kind":"breakpoint","seq":1,"id":1,"phase":"request","event":"resumed"}"#,
            r#"{"kind":"breakpoint","seq":1,"id":2,"phase":"response","event":"hit"}"#,
            r#"{"kind":"breakpoint","seq":1,"id":2,"phase":"response","event":"edited"}"#,
        ]
    );
    // They are lines about an exchange, not exchanges: the session has one entry.
    assert_eq!(proxy.reader().entries().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_exchange_is_not_timed_out_by_the_client_connections_clocks() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let proxy = proxy_with(both_kinds(), None, |cfg| {
        cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone());
        cfg.limits.idle = Duration::from_millis(250);
        cfg.limits.head = Duration::from_millis(250);
    })
    .await;
    // Held several times as long as a connection may be idle, or a head may take.
    let mut h1_request = begin(&proxy, get(&origin, "/bp/a")).await;
    let mut h1_response = begin(&proxy, get(&origin, "/rp/b")).await;
    let send = h2_to(&proxy, &tls).await;
    let h2_request = tokio::spawn(h2_send(send.clone(), "GET", tls.url("/bp/c"), vec![], None));
    let h2_response = tokio::spawn(h2_send(send.clone(), "GET", tls.url("/rp/d"), vec![], None));
    let list = held(&proxy, 4).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(proxy.running().held().len(), 4, "a held exchange was let go of by a clock");
    for one in &list {
        proxy.running().resume_held(one.id, None).unwrap();
    }
    assert_eq!(answer(&mut h1_request, "GET").await.status, 200);
    assert_eq!(answer(&mut h1_response, "GET").await.status, 200);
    assert_eq!(h2_request.await.unwrap().unwrap().0, 200);
    assert_eq!(h2_response.await.unwrap().unwrap().0, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_goes_away_while_held_releases_the_hold() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let proxy = proxy_with(both_kinds(), None, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;

    // HTTP/1, at the request and at the response: the client hangs up.
    for (path, phase, seq) in [("/bp/a", "request", 1u64), ("/rp/b", "response", 2)] {
        let io = begin(&proxy, get(&origin, path)).await;
        held(&proxy, 1).await;
        drop(io);
        held(&proxy, 0).await;
        proxy.entries(seq as usize).await;
        let raw = proxy.reader().raw(seq).unwrap();
        assert_eq!(raw.outcome, "incomplete", "{path}");
        assert!(noted(&proxy, seq, &["the client", "went away", "held at the", phase, "aborted by the client"]), "{path}: {:?}", raw.notes);
        assert!(raw.rules.contains(&format!("breakpoints#{}", seq - 1)), "{path}: {:?}", raw.rules);
    }
    assert_eq!(origin.seen().iter().map(|seen| seen.target.as_str()).collect::<Vec<_>>(), ["/rp/b"], "a request whose client left while it was held was sent on");

    // HTTP/2: the client takes its stream back.
    let send = h2_to(&proxy, &tls).await;
    let mut ready = send.clone().ready().await.unwrap();
    let (response, _) = ready.send_request(http::Request::get(tls.url("/bp/c")).body(()).unwrap(), true).unwrap();
    held(&proxy, 1).await;
    drop(response);
    held(&proxy, 0).await;
    proxy.entries(3).await;
    assert!(tls.seen().is_empty());
    assert!(noted(&proxy, 3, &["the client", "went away", "held at the request"]), "{:?}", proxy.reader().raw(3).unwrap().notes);
    // The connection is still good.
    assert_eq!(h2_send(send.clone(), "GET", tls.url("/free"), vec![], None).await.unwrap().0, 200);

    let lines = breakpoint_lines(&proxy.session_dir());
    assert_eq!(lines.iter().filter(|line| line.ends_with("\"event\":\"aborted\"}")).count(), 3, "{lines:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_too_large_to_hold_goes_on_as_it_came() {
    let origin = origin_raw_h1();
    let proxy = proxy_with(both_kinds(), None, |_| {}).await;
    let big = noise(EDIT_CAP + 50_000);

    // A request: the head is held, the body is not shown and cannot be replaced.
    let mut io = begin(&proxy, post(&origin, "/bp/up", "X-One: 1\r\n", &big)).await;
    let list = held(&proxy, 1).await;
    assert_eq!((list[0].body.as_deref(), list[0].body_too_large), (None, true));
    assert_eq!((origin.connections(), origin.seen().len()), (0, 0));
    for (change, said) in [(json!({"body_b64": b64(b"small")}), "cannot be replaced"), (json!({"headers": [["Host", origin.authority()], ["Content-Length", "5"]]}), "must stay")] {
        let refused = proxy.running().resume_held(1, edit(change)).unwrap_err();
        assert!(refused.contains(said) && proxy.running().held().len() == 1, "{refused}");
    }
    // Its head can still be changed.
    proxy.running().resume_held(1, edit(json!({"headers": [["Host", origin.authority()], ["X-One", "2"], ["Content-Length", big.len().to_string()]]}))).unwrap();
    assert_eq!(answer(&mut io, "POST").await.status, 200);
    let seen = &origin.seen()[0];
    assert!(seen.body == big && seen.header("x-one") == Some(&b"2"[..]), "the site read {} bytes", seen.body.len());
    proxy.entries(1).await;
    assert!(noted(&proxy, 1, &["breakpoints#0", "larger than"]), "{:?}", proxy.reader().raw(1).unwrap().notes);

    // A response: the same, to the client.
    origin.respond_with(response_of(&[&format!("Content-Length: {}", big.len())], &big));
    let mut io = begin(&proxy, get(&origin, "/rp/down")).await;
    let list = held(&proxy, 1).await;
    assert_eq!((list[0].body.as_deref(), list[0].body_too_large, list[0].head.status), (None, true, Some(200)));
    silent(&mut io).await;
    assert!(proxy.running().resume_held(2, edit(json!({"body_b64": ""}))).is_err());
    proxy.running().resume_held(2, edit(json!({"status": 203}))).unwrap();
    let res = answer(&mut io, "GET").await;
    assert!(res.status == 203 && res.body == big, "{} bytes arrived", res.body.len());
}

/// The control socket, as the command line and the window use it.
#[tokio::test(flavor = "multi_thread")]
async fn the_control_socket_lists_resumes_and_aborts() {
    let origin = origin_raw_h1();
    let mut path = std::path::PathBuf::new();
    let proxy = proxy_with(both_kinds(), None, |cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
    })
    .await;
    let (read, mut write) = UnixStream::connect(&path).await.unwrap().into_split();
    let mut replies = BufReader::new(read).lines();
    let mut ask = async |command: Value| -> Value {
        write.write_all(format!("{command}\n").as_bytes()).await.unwrap();
        let line = tokio::time::timeout(Duration::from_secs(20), replies.next_line()).await.expect("the control socket is silent").unwrap();
        serde_json::from_str(&line.expect("closed without a reply")).unwrap()
    };
    assert_eq!(ask(json!({"cmd": "breakpoints", "op": "list"})).await, json!({"ok": true, "held": []}));

    let mut io = begin(&proxy, post(&origin, "/bp/a?x=1", "", b"hello")).await;
    held(&proxy, 1).await;
    let listed = ask(json!({"cmd": "breakpoints", "op": "list"})).await;
    let one = &listed["held"][0];
    assert_eq!(listed["ok"], true);
    assert_eq!((&one["id"], &one["seq"], &one["phase"], &one["body_length"], &one["body_too_large"], &one["rule"]), (&json!(1), &json!(1), &json!("request"), &json!(5), &json!(false), &json!("breakpoints#0")));
    // The list says how long a body is, and carries none: it is asked for every two seconds
    // while anything is held. The body is asked for by itself, once.
    assert!(one.get("body_b64").is_none(), "{one}");
    assert_eq!(ask(json!({"cmd": "breakpoints", "op": "body", "id": 1})).await, json!({"ok": true, "id": 1, "body_b64": b64(b"hello"), "body_too_large": false, "body_decoded_from": null}));
    assert_eq!(one["head"], json!({"method": "POST", "url": origin.url("/bp/a?x=1"), "headers": [["Host", origin.authority()], ["Content-Length", "5"]]}));
    assert!(one["since"].as_str().is_some_and(|since| since.len() >= 20 && since.contains('T')), "{one}");

    // What cannot be done says so, and changes nothing.
    for (command, said) in [
        (json!({"cmd": "breakpoints"}), "\"op\""),
        (json!({"cmd": "breakpoints", "op": "resume"}), "\"id\""),
        (json!({"cmd": "breakpoints", "op": "resume", "id": 9}), "nothing is held under id 9"),
        (json!({"cmd": "breakpoints", "op": "abort", "id": 9}), "nothing is held under id 9"),
        (json!({"cmd": "breakpoints", "op": "body", "id": 9}), "nothing is held under id 9"),
        (json!({"cmd": "breakpoints", "op": "body"}), "\"id\""),
        (json!({"cmd": "breakpoints", "op": "resume", "id": 1, "edit": {"status": 200}}), "no status"),
        (json!({"cmd": "breakpoints", "op": "resume", "id": 1, "edit": {"bodyb64": ""}}), "unknown field"),
        (json!({"cmd": "breakpoints", "op": "resume", "id": 1, "edit": "x"}), "must be an object"),
    ] {
        let reply = ask(command.clone()).await;
        assert!(reply["ok"] == false && reply["error"].as_str().unwrap().contains(said), "{command}: {reply}");
    }
    assert_eq!(proxy.running().held().len(), 1);

    // The head as it was listed, changed, is an edit.
    let mut change = one["head"].clone();
    change["method"] = json!("PUT");
    change["body_b64"] = json!(b64(b"hello, changed"));
    assert_eq!(ask(json!({"cmd": "breakpoints", "op": "resume", "id": 1, "edit": change})).await, json!({"ok": true}));
    assert_eq!(answer(&mut io, "POST").await.status, 200);
    let seen = &origin.seen()[0];
    assert_eq!((seen.method.as_str(), seen.body.as_slice(), seen.header("content-length")), ("PUT", &b"hello, changed"[..], Some(&b"14"[..])));

    // A response, and `"edit": null`; then an abort.
    let mut io = begin(&proxy, get(&origin, "/rp/b")).await;
    held(&proxy, 1).await;
    let listed = ask(json!({"cmd": "breakpoints", "op": "list"})).await;
    let two = &listed["held"][0];
    assert_eq!((&two["phase"], &two["head"]["status"], &two["body_length"], &two["method"], &two["url"]), (&json!("response"), &json!(200), &json!(2), &json!("GET"), &json!(origin.url("/rp/b"))));
    assert_eq!(ask(json!({"cmd": "breakpoints", "op": "body", "id": 2})).await["body_b64"], json!(b64(b"ok")));
    assert!(two["head"].get("method").is_none() && two["head"]["headers"].is_array(), "{two}");
    assert_eq!(ask(json!({"cmd": "breakpoints", "op": "resume", "id": 2, "edit": null})).await, json!({"ok": true}));
    assert_eq!(answer(&mut io, "GET").await.body, b"ok");
    let mut io = begin(&proxy, get(&origin, "/bp/c")).await;
    held(&proxy, 1).await;
    assert_eq!(ask(json!({"cmd": "breakpoints", "op": "body", "id": 3})).await, json!({"ok": true, "id": 3, "body_b64": null, "body_too_large": false, "body_decoded_from": null}));
    assert_eq!(ask(json!({"cmd": "breakpoints", "op": "abort", "id": 3})).await, json!({"ok": true}));
    assert_eq!(read_to_close(&mut io).await, b"");
    assert_eq!(ask(json!({"cmd": "breakpoints", "op": "list"})).await, json!({"ok": true, "held": []}));

    // Two held bodies of a mebibyte each: the list is a few hundred bytes all the same.
    let big = vec![b'x'; 1 << 20];
    let _first = begin(&proxy, post(&origin, "/bp/big1", "", &big)).await;
    let _second = begin(&proxy, post(&origin, "/bp/big2", "", &big)).await;
    held(&proxy, 2).await;
    let listed = ask(json!({"cmd": "breakpoints", "op": "list"})).await;
    assert!(listed.to_string().len() < 4096, "the list carries the bodies: {} bytes", listed.to_string().len());
    assert_eq!(listed["held"][0]["body_length"], json!(1 << 20));
}

/// An edit that gives a request without a body a framing line (the reviewer's case: a
/// `Content-Length: 10` added to a held GET went out with no body, and the site waited for
/// ten bytes that never came): the request goes out framed as it was, and the record says
/// that the line was not used.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_cannot_frame_a_message_for_a_body_it_does_not_have() {
    let origin = origin_raw_h1();
    let proxy = proxy_with(both_kinds(), None, |_| {}).await;
    let mut io = begin(&proxy, get(&origin, "/bp-framing")).await;
    let list = held(&proxy, 1).await;
    let mut headers: Vec<Value> = list[0].head.headers.iter().map(|h| json!([h.name, String::from_utf8_lossy(&h.value)])).collect();
    headers.push(json!(["X-Edited", "1"]));
    headers.push(json!(["Content-Length", "10"]));
    proxy.running().resume_held(list[0].id, edit(json!({"headers": headers}))).unwrap();
    let res = tokio::time::timeout(Duration::from_secs(5), read_response(&mut io, "GET")).await.expect("no answer: the site waits for a body the request does not have").unwrap();
    assert_eq!(res.status, 200);
    let seen = origin.seen();
    assert_eq!((seen[0].header("x-edited"), seen[0].header("content-length")), (Some(&b"1"[..]), None), "{:?}", seen[0].lines());
    proxy.entries(1).await;
    assert!(noted(&proxy, list[0].seq, &["Content-Length", "not used"]), "{:?}", proxy.reader().raw(list[0].seq).unwrap().notes);
}

/// A held HTTP/2 request's pseudo-headers are not the edit's to move, drop or change: they
/// go out first, in the order they came, saying what the method and URL say. (Moved or
/// dropped, the request was taken for one that is not HTTP/2.)
#[tokio::test(flavor = "multi_thread")]
async fn the_pseudo_headers_of_a_held_http2_request_stay_first_and_say_what_method_and_url_say() {
    let tls = origin_tls(&["h2"]);
    let proxy = proxy_with(both_kinds(), None, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let send = h2_to(&proxy, &tls).await;
    let asking = tokio::spawn(h2_send(send, "POST", tls.url("/bp/h2"), vec![("accept", "*/*".to_string())], Some(b"body".to_vec())));
    let list = held(&proxy, 1).await;
    let pseudo: Vec<(String, Vec<u8>)> = list[0].head.headers.iter().filter(|h| h.name.starts_with(':')).map(|h| (h.name.clone(), h.value.clone())).collect();
    assert!(list[0].head.headers[0].name.starts_with(':') && pseudo.len() == 4, "{:?}", list[0].head.headers);
    // The lines with every pseudo-header gone but one, which is moved last and changed.
    let mut lines: Vec<Value> = list[0].head.headers.iter().filter(|h| !h.name.starts_with(':')).map(|h| json!([h.name, String::from_utf8_lossy(&h.value)])).collect();
    lines.push(json!(["x-edited", "1"]));
    lines.push(json!([":method", "DELETE"]));
    proxy.running().resume_held(list[0].id, edit(json!({"headers": lines, "body_b64": b64(b"changed body")}))).unwrap();
    let (status, _, _, _) = asking.await.unwrap().unwrap();
    assert_eq!(status, 200);
    let seen = &tls.seen()[0];
    assert_eq!((seen.method.as_str(), seen.target.as_str(), seen.header("x-edited"), seen.body.as_slice()), ("POST", "/bp/h2", Some(&b"1"[..]), &b"changed body"[..]));
    proxy.entries(1).await;
    let sent = proxy.reader().raw(list[0].seq).unwrap().sent.expect("the request was changed");
    let first: Vec<(String, Vec<u8>)> = sent.headers.iter().take(4).map(|h| (h.name.clone(), h.value.clone())).collect();
    assert_eq!(first, pseudo, "the pseudo-headers, first and as they were: {:?}", sent.headers);
    assert!(sent.headers.iter().skip(4).all(|h| !h.name.starts_with(':')), "{:?}", sent.headers);
}

/// A URL edited together with the lines takes the Host line with it, as an edit of the URL
/// alone does, when the edit left Host as it was; a Host the edit changed is kept.
#[tokio::test(flavor = "multi_thread")]
async fn an_edited_url_takes_the_host_line_with_it_unless_the_edit_changed_host() {
    let (a, b) = (origin_raw_h1(), origin_raw_h1());
    let proxy = proxy_with(both_kinds(), None, |_| {}).await;
    for (path, host) in [("/bp/1", None), ("/bp/2", Some("chosen.test"))] {
        let mut io = begin(&proxy, get(&a, path)).await;
        let list = held(&proxy, 1).await;
        let mut lines: Vec<Value> = list[0].head.headers.iter().map(|h| json!([h.name, String::from_utf8_lossy(&h.value)])).collect();
        if let Some(host) = host {
            lines[0] = json!(["Host", host]);
        }
        lines.push(json!(["X-Edited", "1"]));
        proxy.running().resume_held(list[0].id, edit(json!({"url": b.url(path), "headers": lines}))).unwrap();
        assert_eq!(answer(&mut io, "GET").await.status, 200);
        let seen = b.seen().last().cloned().unwrap();
        let expected = host.map_or_else(|| b.authority(), str::to_string);
        assert_eq!((seen.target.as_str(), seen.header("host"), seen.header("x-edited")), (path, Some(expected.as_bytes()), Some(&b"1"[..])), "{:?}", seen.lines());
    }
    assert!(a.seen().is_empty());
}
