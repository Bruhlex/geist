//! Repeat and compose: requests the proxy makes itself, recorded like any other exchange,
//! and judged where it counts — at a local site that keeps the bytes, the ClientHello and
//! the HTTP/2 opening it was sent.

mod common;
#[path = "common/site.rs"]
mod site;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::*;
use serde_json::{Value, json};
use site::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};
use geist_core::Control;
use geist_core::http1::Header;
use geist_core::replay::{self, ComposeRequest, ReplayIdentity};
use geist_core::upstream::Identity;

fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
    pairs.iter().map(|(name, value)| Header::new(name, value.as_bytes())).collect()
}

fn index_lines(proxy: &TestProxy) -> Vec<Value> {
    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    index.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

fn head_text(seen: &Seen) -> String {
    String::from_utf8_lossy(&seen.head).into_owned()
}

/// One request through the proxy as a client sends it, to be repeated afterwards.
async fn first_request(proxy: &TestProxy, origin: &RawOrigin) -> String {
    let body = "{\"a\":1}";
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nX-Second: 2\r\naCCept: */*\r\nContent-Type: application/json\r\nCookie: a=1; b=2\r\nContent-Length: {}\r\nx-last: z\r\n\r\n{body}",
        origin.url("/again?x=1&y=%20"),
        origin.authority(),
        body.len()
    );
    assert_eq!(raw_exchange(proxy.addr, "POST", request.as_bytes()).await.status, 200);
    proxy.entries(1).await;
    body.to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn repeat_sends_the_same_bytes_again() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let body = first_request(&proxy, &origin).await;

    let seqs = proxy.running().repeat(1, 1, 1, Duration::ZERO).await.unwrap();
    assert_eq!(seqs, [2]);
    let entries = proxy.entries(2).await;
    assert_eq!((entries[1].json["status"].as_u64(), entries[1].json["method"].as_str()), (Some(200), Some("POST")));

    let seen = origin.seen();
    assert_eq!(seen.len(), 2);
    // The head the site got the second time is the first one's, byte for byte.
    assert_eq!(head_text(&seen[1]), head_text(&seen[0]));
    assert!(head_text(&seen[1]).starts_with("POST /again?x=1&y=%20 HTTP/1.1\r\nHost: "), "{}", head_text(&seen[1]));
    assert_eq!((seen[1].body.as_slice(), seen[0].body.as_slice()), (body.as_bytes(), body.as_bytes()));

    // And it is an exchange like the first: the request as it was, the answer it got.
    let (first, again) = (proxy.reader().raw(1).unwrap(), proxy.reader().raw(2).unwrap());
    assert_eq!((&again.method, &again.url, &again.req_headers, &again.proto), (&first.method, &first.url, &first.req_headers, &first.proto));
    assert_eq!((again.status, again.outcome.as_str(), again.req_bytes, again.res_bytes), (200, "complete", body.len() as u64, 2));
    assert_eq!(std::fs::read(proxy.reader().request_body_path(2)).unwrap(), body.as_bytes());
    assert_eq!(std::fs::read(proxy.reader().response_body_path(2)).unwrap(), b"ok");
    assert!(proxy.reader().detail(2).unwrap().contains("POST "), "{}", proxy.reader().detail(2).unwrap());
    // Nothing was added or left out on the way, so nothing is said about that.
    assert!(!again.notes.iter().any(|note| note.contains("added") || note.contains("not forwarded")), "{:?}", again.notes);
}

#[tokio::test(flavor = "multi_thread")]
async fn repeat_is_recorded_with_repeat_of_and_client_repeat() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    first_request(&proxy, &origin).await;
    assert_eq!(proxy.running().repeat(1, 2, 1, Duration::ZERO).await.unwrap(), [2, 3]);
    proxy.entries(3).await;

    for seq in [2, 3] {
        let raw = proxy.reader().raw(seq).unwrap();
        assert_eq!((raw.client.as_str(), raw.repeat_of, raw.conn, raw.stream), ("repeat", Some(1), None, None));
        assert!(raw.notes.iter().any(|note| note.contains("repeat of exchange 1")), "{:?}", raw.notes);
        let json: Value = serde_json::from_str(&proxy.reader().raw_json(seq).unwrap()).unwrap();
        assert_eq!((json["client"].as_str(), json["repeat_of"].as_u64()), (Some("repeat"), Some(1)));
        // Both of its index lines say so: whoever follows the index knows what a line is
        // when it begins, not only when it has ended.
        let lines: Vec<Value> = index_lines(&proxy).into_iter().filter(|line| line["seq"] == seq).collect();
        assert_eq!(lines.iter().map(|line| line["kind"].as_str().unwrap()).collect::<Vec<_>>(), ["begin", "http"]);
        for line in &lines {
            assert_eq!((line["client"].as_str(), line["repeat_of"].as_u64()), (Some("repeat"), Some(1)), "{line}");
        }
    }
    // What a client sent is not a repeat of anything, and its record does not grow a field.
    let first: Value = serde_json::from_str(&proxy.reader().raw_json(1).unwrap()).unwrap();
    assert!(first.get("repeat_of").is_none() && proxy.reader().raw(1).unwrap().repeat_of.is_none());
    assert!(index_lines(&proxy).iter().filter(|line| line["seq"] == 1).all(|line| line.get("repeat_of").is_none()));
}

/// An origin that counts how many requests it is answering at once, and takes its time.
struct Counting {
    addr: SocketAddr,
    now: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    starts: Arc<std::sync::Mutex<Vec<Instant>>>,
}

fn origin_counting(hold: Duration) -> Counting {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    let counting = Counting { addr, now: Arc::default(), peak: Arc::default(), total: Arc::default(), starts: Arc::default() };
    let (now, peak, total, starts) = (counting.now.clone(), counting.peak.clone(), counting.total.clone(), counting.starts.clone());
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let (now, peak, total, starts) = (now.clone(), peak.clone(), total.clone(), starts.clone());
            tokio::spawn(async move {
                loop {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        match tcp.read_u8().await {
                            Ok(byte) => head.push(byte),
                            Err(_) => return,
                        }
                    }
                    starts.lock().unwrap().push(Instant::now());
                    total.fetch_add(1, Ordering::SeqCst);
                    peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    tokio::time::sleep(hold).await;
                    now.fetch_sub(1, Ordering::SeqCst);
                    if tcp.write_all(OK_RESPONSE).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    counting
}

#[tokio::test(flavor = "multi_thread")]
async fn repeat_count_and_concurrency() {
    let origin = origin_counting(Duration::from_millis(150));
    let proxy = start_proxy(|_| {}).await;
    let request = format!("GET http://{}/n HTTP/1.1\r\nHost: {}\r\n\r\n", origin.addr, origin.addr);
    assert_eq!(raw_exchange(proxy.addr, "GET", request.as_bytes()).await.status, 200);
    proxy.entries(1).await;
    origin.peak.store(0, Ordering::SeqCst);

    let seqs = proxy.running().repeat(1, 10, 3, Duration::ZERO).await.unwrap();
    assert_eq!(seqs, (2..=11).collect::<Vec<u64>>());
    let entries = proxy.entries(11).await;
    assert!(entries.iter().all(|entry| entry.json["status"] == 200), "{entries:#?}");
    assert_eq!(origin.total.load(Ordering::SeqCst), 11);
    // Three at once, as asked, and never a fourth.
    assert_eq!(origin.peak.load(Ordering::SeqCst), 3);

    // One at a time is one at a time; and a delay is between one start and the next.
    origin.peak.store(0, Ordering::SeqCst);
    origin.starts.lock().unwrap().clear();
    let began = Instant::now();
    let seqs = proxy.running().repeat(1, 3, 1, Duration::from_millis(200)).await.unwrap();
    assert_eq!(seqs, [12, 13, 14]);
    // The call is back when the last one has begun: after two delays (and two answers).
    assert!(began.elapsed() >= Duration::from_millis(400), "{:?}", began.elapsed());
    proxy.entries(14).await;
    assert_eq!(origin.peak.load(Ordering::SeqCst), 1);
    let starts = origin.starts.lock().unwrap().clone();
    assert_eq!(starts.len(), 3);
    for pair in starts.windows(2) {
        assert!(pair[1] - pair[0] >= Duration::from_millis(190), "{:?}", pair[1] - pair[0]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn repeat_over_the_limit_is_refused() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    first_request(&proxy, &origin).await;
    assert_eq!((replay::REPEAT_MAX, replay::REPEAT_CONCURRENCY_MAX), (1000, 32));

    let over = proxy.running().repeat(1, 1001, 1, Duration::ZERO).await.unwrap_err().to_string();
    assert!(over.contains("1001") && over.contains("1000"), "{over}");
    let wide = proxy.running().repeat(1, 10, 33, Duration::ZERO).await.unwrap_err().to_string();
    assert!(wide.contains("33") && wide.contains("32"), "{wide}");
    for (count, concurrency) in [(0, 1), (1, 0)] {
        let none = proxy.running().repeat(1, count, concurrency, Duration::ZERO).await.unwrap_err().to_string();
        assert!(none.contains("at least 1"), "{none}");
    }
    // Refused whole: not one of them went out, and nothing was recorded.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(origin.seen().len(), 1);
    assert_eq!(proxy.reader().entries().unwrap().len(), 1);
    // At the limit it is taken.
    assert_eq!(proxy.running().repeat(1, 2, 32, Duration::ZERO).await.unwrap().len(), 2);
    proxy.entries(3).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn repeat_of_a_seq_that_is_not_there_is_an_error() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    first_request(&proxy, &origin).await;
    for missing in [0, 2, 99] {
        let error = proxy.running().repeat(missing, 1, 1, Duration::ZERO).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(error.to_string().contains(&format!("no exchange {missing}")), "{error}");
    }
    // A request the proxy refused has no URL to send anything to.
    let mut io = proxy.connect().await;
    io.write_all(b"GET /origin-form HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    assert_eq!(read_response(&mut io, "GET").await.unwrap().status, 400);
    proxy.entries(2).await;
    let refused = proxy.running().repeat(2, 1, 1, Duration::ZERO).await.unwrap_err().to_string();
    assert!(refused.contains("URL") && refused.contains("/origin-form"), "{refused}");
    assert_eq!(origin.seen().len(), 1);
    assert_eq!(proxy.reader().entries().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn compose_sends_what_was_given_in_order() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let host = origin.authority();
    let given = headers(&[("X-Zebra", "1"), ("Host", &host), ("accept", "*/*"), ("X-Apple", "2"), ("x-zebra", "3"), ("Content-Length", "5"), ("COOKIE", "k=v")]);
    let request = ComposeRequest { method: "PUT".into(), url: origin.url("/made?b=2&a=1"), headers: given.clone(), body: b"hello".to_vec(), proto: None };
    let seq = proxy.running().compose(request, ReplayIdentity::Plain).await.unwrap();
    assert_eq!(seq, 1);
    proxy.entries(1).await;

    // On the wire: the lines given, in the order given, spelled as given, and no other.
    // (Two lines of one name leave together, as for every request: the record says so.)
    let seen = origin.seen();
    assert_eq!(
        head_text(&seen[0]),
        format!("PUT /made?b=2&a=1 HTTP/1.1\r\nX-Zebra: 1\r\nX-Zebra: 3\r\nHost: {host}\r\naccept: */*\r\nX-Apple: 2\r\nContent-Length: 5\r\nCOOKIE: k=v\r\n\r\n")
    );
    assert_eq!(seen[0].body, b"hello");
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.client.as_str(), raw.repeat_of, raw.conn), ("compose", None, None));
    assert_eq!((raw.method.as_str(), raw.url.as_str(), raw.proto.as_str(), raw.status, raw.outcome.as_str()), ("PUT", origin.url("/made?b=2&a=1").as_str(), "HTTP/1.1", 200, "complete"));
    assert_eq!(raw.req_headers, given, "the record holds the head as it was given");
    assert!(raw.notes.iter().any(|note| note.contains("upstream header order differs") && note.contains("X-Zebra")), "{:?}", raw.notes);
    assert!(!raw.notes.iter().any(|note| note.contains("added")), "{:?}", raw.notes);
    // No identity is claimed for a request that sent no ClientHello.
    assert_eq!(raw.identity, None);

    // What the transport had to add is said: a body needs a length, HTTP/1.1 a Host.
    let bare = ComposeRequest { method: "POST".into(), url: origin.url("/bare"), headers: headers(&[("X-Only", "1")]), body: b"abc".to_vec(), proto: Some("http/1.1".into()) };
    assert_eq!(proxy.running().compose(bare, ReplayIdentity::Plain).await.unwrap(), 2);
    proxy.entries(2).await;
    let seen = origin.seen();
    assert_eq!(head_text(&seen[1]), format!("POST /bare HTTP/1.1\r\nX-Only: 1\r\ncontent-length: 3\r\nhost: {host}\r\n\r\n"));
    assert_eq!(seen[1].body, b"abc");
    let raw = proxy.reader().raw(2).unwrap();
    assert_eq!(raw.req_headers, headers(&[("X-Only", "1")]));
    assert!(raw.notes.iter().any(|note| note.contains("content-length: 3") && note.contains("added")), "{:?}", raw.notes);
    assert!(raw.notes.iter().any(|note| note.contains("Host") && note.contains("added") && note.contains(&format!("`host: {host}`"))), "{:?}", raw.notes);

    // Hop-by-hop lines and pseudo-headers do not go out; the first is said, the second is
    // what method and URL already say.
    let hop = ComposeRequest {
        method: "GET".into(),
        url: origin.url("/hop"),
        headers: headers(&[(":method", "GET"), (":path", "/hop"), ("Host", &host), ("Connection", "keep-alive"), ("X-Kept", "1")]),
        body: Vec::new(),
        proto: None,
    };
    assert_eq!(proxy.running().compose(hop, ReplayIdentity::Plain).await.unwrap(), 3);
    proxy.entries(3).await;
    assert_eq!(head_text(&origin.seen()[2]), format!("GET /hop HTTP/1.1\r\nHost: {host}\r\nX-Kept: 1\r\n\r\n"));
    let raw = proxy.reader().raw(3).unwrap();
    assert_eq!(raw.req_headers, headers(&[(":method", "GET"), (":path", "/hop"), ("Host", &host), ("Connection", "keep-alive"), ("X-Kept", "1")]));
    assert!(raw.notes.iter().any(|note| note.contains("not forwarded") && note.contains("Connection")), "{:?}", raw.notes);
    assert!(raw.notes.iter().any(|note| note.contains("pseudo-headers") && note.contains("not sent as lines")), "{:?}", raw.notes);

    // A body that asks to be chunked is chunked by the upstream client, under its own line,
    // as a client's is; and nothing is added to a request that has no body.
    let chunked = ComposeRequest { method: "POST".into(), url: origin.url("/chunked"), headers: headers(&[("Host", &host), ("Transfer-Encoding", "chunked")]), body: b"abc".to_vec(), proto: None };
    let empty = ComposeRequest { method: "POST".into(), url: origin.url("/empty"), headers: headers(&[("Host", &host)]), body: Vec::new(), proto: None };
    // The upstream client chunks no GET: its body goes out by its length or not at all.
    let get = ComposeRequest { method: "GET".into(), url: origin.url("/get"), headers: headers(&[("Host", &host), ("Transfer-Encoding", "chunked")]), body: b"abc".to_vec(), proto: None };
    for (nth, request) in [chunked, empty, get].into_iter().enumerate() {
        assert_eq!(proxy.running().compose(request, ReplayIdentity::Plain).await.unwrap(), 4 + nth as u64);
    }
    proxy.entries(6).await;
    let seen = origin.seen();
    let at = |path: &str| seen.iter().find(|seen| seen.target == path).unwrap_or_else(|| panic!("no request for {path}"));
    assert_eq!(head_text(at("/chunked")), format!("POST /chunked HTTP/1.1\r\nHost: {host}\r\ntransfer-encoding: chunked\r\n\r\n"));
    assert_eq!(at("/chunked").body, b"abc");
    assert!(proxy.reader().raw(4).unwrap().notes.iter().any(|note| note.contains("chunked") && note.contains("upstream client's own")), "{:?}", proxy.reader().raw(4).unwrap().notes);
    assert_eq!(head_text(at("/empty")), format!("POST /empty HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    assert_eq!(proxy.reader().raw(5).unwrap().notes, ["sent by the proxy itself: a composed request"]);
    assert_eq!(head_text(at("/get")), format!("GET /get HTTP/1.1\r\nHost: {host}\r\ncontent-length: 3\r\n\r\n"));
    assert_eq!(at("/get").body, b"abc");
}

/// A request the proxy makes itself is a request like any other to the rules: a block
/// rule answers it, and what a rule changes of it is changed, and recorded as changed.
#[tokio::test(flavor = "multi_thread")]
async fn compose_goes_through_the_rules() {
    use geist_core::rules::Rules;
    let origin = origin_raw_h1();
    origin.respond_with(&b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nSet-Cookie: a=1\r\nContent-Length: 2\r\n\r\nok"[..]);
    let proxy = start_proxy(|_| {}).await;
    let rules = json!({"version": 1, "block": [{"match": {"path": "/ads/*"}}, {"match": {"path": "/gone"}, "action": "drop"}], "no_caching": {"on": true}, "block_cookies": {"on": true}});
    proxy.running().set_rules(Rules::from_json(&rules).unwrap()).unwrap();
    let compose = |path: &str| ComposeRequest { method: "POST".into(), url: origin.url(path), headers: headers(&[("Host", &origin.authority()), ("Cookie", "k=v"), ("If-None-Match", "\"v0\""), ("Content-Length", "2")]), body: b"hi".to_vec(), proto: None };

    // Blocked: the rule answers, nothing leaves.
    let seq = proxy.running().compose(compose("/ads/1"), ReplayIdentity::Plain).await.unwrap();
    proxy.entries(1).await;
    assert!(origin.seen().is_empty(), "a blocked request reached the site");
    let raw = proxy.reader().raw(seq).unwrap();
    assert_eq!((raw.client.as_str(), raw.status, raw.outcome.as_str(), raw.rules.as_slice()), ("compose", 403, "complete", &["block#0".to_string()][..]));
    assert!(raw.notes.iter().any(|note| note.contains("rule block#0 answered") && note.contains("nothing was sent to the site")), "{:?}", raw.notes);
    assert!(String::from_utf8_lossy(&std::fs::read(proxy.reader().response_body_path(seq)).unwrap()).contains("blocked by rule block#0"));
    assert_eq!(std::fs::read(proxy.reader().request_body_path(seq)).unwrap(), b"hi", "the request as it was given is on record");

    // Dropped: there is no client connection to close; the exchange ends without a response.
    let seq = proxy.running().compose(compose("/gone"), ReplayIdentity::Plain).await.unwrap();
    proxy.entries(2).await;
    let raw = proxy.reader().raw(seq).unwrap();
    assert_eq!((raw.status, raw.outcome.as_str(), raw.rules.as_slice()), (0, "failed", &["block#1".to_string()][..]));
    assert!(raw.error.as_deref().is_some_and(|e| e.contains("block#1") && e.contains("nothing was sent to the site")), "{:?}", raw.error);
    assert!(origin.seen().is_empty());

    // Not blocked: it leaves as the rules make it, and the record has both versions.
    let seq = proxy.running().compose(compose("/page"), ReplayIdentity::Plain).await.unwrap();
    proxy.entries(3).await;
    let seen = origin.seen();
    assert_eq!(head_text(&seen[0]), format!("POST /page HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n\r\n", origin.authority()));
    assert_eq!(seen[0].body, b"hi");
    let raw = proxy.reader().raw(seq).unwrap();
    assert_eq!(raw.rules, ["no_caching", "block_cookies"]);
    assert_eq!(raw.req_headers, compose("/page").headers, "the head as it was given");
    let names = |list: &[Header]| list.iter().map(|h| h.name.to_ascii_lowercase()).collect::<Vec<_>>();
    assert_eq!(names(&raw.sent.as_ref().expect("what left differs").headers), ["host", "content-length", "cache-control", "pragma"]);
    assert_eq!(names(&raw.res_headers), ["etag", "set-cookie", "content-length"]);
    // Nobody is delivered a composed request's response; the record still says what the
    // rules made of it.
    assert_eq!(names(&raw.delivered.as_ref().expect("the rules changed the response head").headers), ["content-length", "cache-control", "expires"]);

    // A repeat of it goes through the rules that are in force when it is repeated.
    proxy.running().set_rules(Rules::default()).unwrap();
    let again = proxy.running().repeat(seq, 1, 1, Duration::ZERO).await.unwrap();
    proxy.entries(4).await;
    let raw = proxy.reader().raw(again[0]).unwrap();
    assert_eq!((raw.rules.len(), &raw.sent, origin.seen()[1].header("cookie")), (0, &None, Some(&b"k=v"[..])));

    // Map Remote sends it elsewhere, Map Local answers it from a file.
    let other = origin_raw_h1();
    let file = proxy.tmp.path().join("local.json");
    std::fs::write(&file, b"{\"local\":true}").unwrap();
    let rules = json!({"version": 1, "map_local": [{"match": {"path": "/config"}, "path": file.to_str().unwrap()}], "map_remote": [{"match": {"path": "/moved/*"}, "to": format!("http://{}/v2", other.authority())}]});
    proxy.running().set_rules(Rules::from_json(&rules).unwrap()).unwrap();
    let moved = proxy.running().compose(compose("/moved/x?y=1"), ReplayIdentity::Plain).await.unwrap();
    let local = proxy.running().compose(compose("/config"), ReplayIdentity::Plain).await.unwrap();
    proxy.entries(6).await;
    assert_eq!(head_text(&other.seen()[0]), format!("POST /v2/x?y=1 HTTP/1.1\r\nHost: {}\r\nCookie: k=v\r\nIf-None-Match: \"v0\"\r\nContent-Length: 2\r\n\r\n", other.authority()));
    let raw = proxy.reader().raw(moved).unwrap();
    assert_eq!((raw.url.as_str(), raw.sent.as_ref().map(|s| s.url.as_str()), raw.rules.as_slice()), (origin.url("/moved/x?y=1").as_str(), Some(other.url("/v2/x?y=1").as_str()), &["map_remote#0".to_string()][..]));
    let raw = proxy.reader().raw(local).unwrap();
    assert_eq!((raw.status, raw.outcome.as_str(), raw.rules.as_slice()), (200, "complete", &["map_local#0".to_string()][..]));
    assert_eq!(std::fs::read(proxy.reader().response_body_path(local)).unwrap(), b"{\"local\":true}");
    assert_eq!(origin.seen().len(), 2, "a mapped request reached the site it named");
}

#[tokio::test(flavor = "multi_thread")]
async fn compose_refuses_what_cannot_be_sent_and_records_what_fails() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let request = |method: &str, url: &str, pairs: &[(&str, &str)], body: &[u8], proto: Option<&str>| ComposeRequest {
        method: method.into(),
        url: url.into(),
        headers: headers(pairs),
        body: body.to_vec(),
        proto: proto.map(str::to_string),
    };
    let refused = |request: ComposeRequest, identity: ReplayIdentity| {
        let running = proxy.running();
        async move { running.compose(request, identity).await.unwrap_err().to_string() }
    };
    let url = origin.url("/x");
    for bad in ["", "no scheme", "/path/only", "ftp://example.test/", "http://", "http:///nohost", "https://a b/"] {
        let error = refused(request("GET", bad, &[], b"", None), ReplayIdentity::Plain).await;
        assert!(error.contains("URL") && error.contains("http://"), "{bad:?}: {error}");
    }
    for bad in ["", "GE T", "GET\r\n"] {
        let error = refused(request(bad, &url, &[], b"", None), ReplayIdentity::Plain).await;
        assert!(error.contains("method"), "{bad:?}: {error}");
    }
    let error = refused(request("GET", &url, &[("bad name", "1")], b"", None), ReplayIdentity::Plain).await;
    assert!(error.contains("header") && error.contains("bad name"), "{error}");
    let error = refused(request("GET", &url, &[("X", "a\r\nInjected: 1")], b"", None), ReplayIdentity::Plain).await;
    assert!(error.contains("header") && error.contains('X'), "{error}");
    let error = refused(request("POST", &url, &[("Content-Length", "9")], b"abc", None), ReplayIdentity::Plain).await;
    assert!(error.contains("content-length") && error.contains('9') && error.contains('3'), "{error}");
    let error = refused(request("GET", &url, &[], b"", Some("spdy")), ReplayIdentity::Plain).await;
    assert!(error.contains("spdy") && error.contains("h2") && error.contains("http/1.1"), "{error}");
    let error = refused(request("GET", &url, &[], b"", Some("h2")), ReplayIdentity::Plain).await;
    assert!(error.contains("https"), "{error}");
    let error = refused(request("GET", &url, &[], b"", None), ReplayIdentity::Profile("netscape_4".into())).await;
    assert!(error.contains("unknown profile") && error.contains("netscape_4") && error.contains("chrome_"), "{error}");
    let error = refused(request("GET", &url, &[], b"", None), ReplayIdentity::MirrorOf(77)).await;
    assert!(error.contains("connection 77"), "{error}");
    // Nothing of all that went anywhere or left a record.
    assert!(origin.seen().is_empty() && proxy.reader().entries().unwrap().is_empty());

    // A request that can be sent and fails is an exchange that failed, with its number.
    let dead = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let seq = proxy.running().compose(request("GET", &format!("http://{dead}/gone"), &[], b"", None), ReplayIdentity::Plain).await.unwrap();
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].seq, seq);
    let raw = proxy.reader().raw(seq).unwrap();
    assert_eq!((raw.outcome.as_str(), raw.status, raw.client.as_str()), ("failed", 0, "compose"));
    assert!(raw.error.as_deref().is_some_and(|error| error.starts_with("upstream: ")), "{:?}", raw.error);
}

#[tokio::test(flavor = "multi_thread")]
async fn with_recording_off_repeat_and_compose_are_refused() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    first_request(&proxy, &origin).await;
    proxy.running().session().set_recording(false);
    let repeat = proxy.running().repeat(1, 1, 1, Duration::ZERO).await.unwrap_err().to_string();
    let request = ComposeRequest { method: "GET".into(), url: origin.url("/off"), headers: Vec::new(), body: Vec::new(), proto: None };
    let compose = proxy.running().compose(request.clone(), ReplayIdentity::Plain).await.unwrap_err().to_string();
    for error in [&repeat, &compose] {
        assert!(error.contains("recording is off") && error.contains("record on"), "{error}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(origin.seen().len(), 1, "a request went out that could not be shown");
    proxy.running().session().set_recording(true);
    assert_eq!(proxy.running().compose(request, ReplayIdentity::Plain).await.unwrap(), 2);
    proxy.entries(2).await;
}

/// The site of the mirror tests, a proxy that trusts it, and one request of a Chrome that
/// speaks `alpn` through that proxy: exchange 1 on connection 1, mirrored.
async fn chrome_was_here(alpn: &[&str]) -> (Site, TestProxy) {
    let site = site(alpn);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    {
        let chrome = browser(&proxy, "chrome_149");
        let chrome = if alpn.contains(&"h2") { chrome } else { chrome.http1_only() }.build().unwrap();
        let res = chrome.get(site.url("/first")).header("X-Test", "1").send().await.unwrap();
        assert_eq!(res.status(), 200);
    }
    proxy.entries(1).await;
    assert_eq!(proxy.reader().raw(1).unwrap().identity.as_deref(), Some("mirrored"));
    conn_record(&proxy, 1, |record| !record["identity"].is_null() && !record["end"].is_null()).await;
    // The client and its connection are gone: what is repeated is repeated from the record.
    site.all_closed().await;
    (site, proxy)
}

fn conn_file(proxy: &TestProxy, id: u64) -> PathBuf {
    proxy.session_dir().join(format!("raw/conn/{id:06}.json"))
}

#[tokio::test(flavor = "multi_thread")]
async fn repeat_rebuilds_the_recorded_identity_or_says_what_it_used() {
    let (site, proxy) = chrome_was_here(&["http/1.1"]).await;
    let record: Value = serde_json::from_str(&proxy.reader().connection_json(1).unwrap()).unwrap();

    assert_eq!(proxy.running().repeat(1, 1, 1, Duration::ZERO).await.unwrap(), [2]);
    proxy.entries(2).await;
    let again = proxy.reader().raw(2).unwrap();
    assert_eq!(again.identity.as_deref(), Some("mirrored"), "{:?}", again.notes);
    assert!(again.notes.iter().any(|note| note.contains("rebuilt from the ClientHello of connection 1")), "{:?}", again.notes);
    let visits = site.visits();
    assert_eq!(visits.len(), 2, "the repeat did not come on a connection of its own");
    // The site saw the client that was recorded: JA4 and every part of the hello.
    assert_eq!(visits[1].hello.ja4().ja4, visits[0].hello.ja4().ja4);
    assert_eq!(visits[1].hello.ja4().ja4, record["client_hello"]["ja4"].as_str().unwrap());
    assert_same_client(&record, &visits[1]);
    // And the same request.
    assert_eq!(visits[1].head, visits[0].head);

    // Without the connection's record there is no hello to rebuild: the exchange says
    // which profile stood in, and why, and is not called mirrored.
    std::fs::remove_file(conn_file(&proxy, 1)).unwrap();
    assert_eq!(proxy.running().repeat(1, 1, 1, Duration::ZERO).await.unwrap(), [3]);
    proxy.entries(3).await;
    let stood_in = proxy.reader().raw(3).unwrap();
    assert_eq!(stood_in.identity.as_deref(), Some("nearest:chrome_149"), "{:?}", stood_in.notes);
    assert!(stood_in.notes.iter().any(|note| note.contains("connection 1") && note.contains("User-Agent") && note.contains("nearest:chrome_149")), "{:?}", stood_in.notes);
    assert_eq!((stood_in.status, site.visits().len()), (200, 3));

    // A record that is there and holds no hello that can be read is the same case.
    std::fs::write(conn_file(&proxy, 1), "{\"conn\":1,\"client_hello\":{\"raw\":\"AAAA\"}}").unwrap();
    assert_eq!(proxy.running().repeat(1, 1, 1, Duration::ZERO).await.unwrap(), [4]);
    proxy.entries(4).await;
    let unreadable = proxy.reader().raw(4).unwrap();
    assert_eq!(unreadable.identity.as_deref(), Some("nearest:chrome_149"), "{:?}", unreadable.notes);
}

#[tokio::test(flavor = "multi_thread")]
async fn repeat_of_an_http2_exchange_shows_the_site_the_same_http2_client() {
    let (site, proxy) = chrome_was_here(&["h2", "http/1.1"]).await;
    let record = conn_record(&proxy, 1, |record| !record["h2"].is_null()).await;
    assert_eq!(proxy.reader().raw(1).unwrap().proto, "HTTP/2.0");

    assert_eq!(proxy.running().repeat(1, 1, 1, Duration::ZERO).await.unwrap(), [2]);
    proxy.entries(2).await;
    let again = proxy.reader().raw(2).unwrap();
    assert_eq!((again.identity.as_deref(), again.proto.as_str(), again.status), (Some("mirrored"), "HTTP/2.0", 200), "{:?}", again.notes);
    // The record of the repeat holds the request as it was recorded, pseudo-headers and all.
    assert_eq!(again.req_headers, proxy.reader().raw(1).unwrap().req_headers);
    let visits = site.visits();
    assert_eq!(visits.len(), 2);
    assert_same_client(&record, &visits[1]);
    let (first, second) = (visits[0].h2.as_ref().unwrap(), visits[1].h2.as_ref().unwrap());
    assert_eq!(second.akamai(), first.akamai());
    assert_eq!((second.first_stream, &second.pseudo), (first.first_stream, &first.pseudo));
}

#[tokio::test(flavor = "multi_thread")]
async fn compose_goes_out_as_the_identity_asked_for() {
    let (site, proxy) = chrome_was_here(&["h2", "http/1.1"]).await;
    let record = conn_record(&proxy, 1, |record| !record["h2"].is_null()).await;
    let chrome_ja4 = site.visits()[0].hello.ja4().ja4;
    let request = |path: &str| ComposeRequest { method: "GET".into(), url: site.url(path), headers: headers(&[("X-Made", "1")]), body: Vec::new(), proto: None };

    // The mirror of a connection on record: that client, to the site.
    let seq = proxy.running().compose(request("/mirror"), ReplayIdentity::MirrorOf(1)).await.unwrap();
    proxy.entries(2).await;
    let raw = proxy.reader().raw(seq).unwrap();
    assert_eq!((raw.identity.as_deref(), raw.status, raw.client.as_str()), (Some("mirrored"), 200, "compose"), "{:?}", raw.notes);
    // No version was asked for: the site chose, and the record says what it chose.
    assert_eq!(raw.proto, "HTTP/2.0");
    assert_same_client(&record, &site.visits()[1]);

    // A profile by name, and no emulation: named as such, and not Chrome's hello.
    let seq = proxy.running().compose(request("/profile"), ReplayIdentity::Profile("firefox_151".into())).await.unwrap();
    proxy.entries(3).await;
    assert_eq!(proxy.reader().raw(seq).unwrap().identity.as_deref(), Some("profile:firefox_151"));
    let seq = proxy.running().compose(request("/plain"), ReplayIdentity::Plain).await.unwrap();
    proxy.entries(4).await;
    assert_eq!(proxy.reader().raw(seq).unwrap().identity.as_deref(), Some("plain"));
    let visits = site.visits();
    assert_eq!(visits.len(), 4);
    let (firefox_ja4, plain_ja4) = (visits[2].hello.ja4().ja4, visits[3].hello.ja4().ja4);
    assert!(firefox_ja4 != chrome_ja4 && plain_ja4 != chrome_ja4 && plain_ja4 != firefox_ja4, "{chrome_ja4} {firefox_ja4} {plain_ja4}");

    // With no identity named, a composed request has no client to be: it goes out as a
    // request that came on no client connection does, and the record says so.
    let seq = proxy.running().compose(request("/default"), ReplayIdentity::Recorded).await.unwrap();
    proxy.entries(5).await;
    let raw = proxy.reader().raw(seq).unwrap();
    assert_eq!(raw.identity.as_deref(), Some("plain"), "{:?}", raw.notes);
    assert!(raw.notes.iter().any(|note| note.contains("identity")), "{:?}", raw.notes);

    // An HTTP version asked for is the version spoken.
    let mut one = request("/h1");
    one.proto = Some("http/1.1".into());
    let seq = proxy.running().compose(one, ReplayIdentity::Profile("firefox_151".into())).await.unwrap();
    proxy.entries(6).await;
    assert_eq!(proxy.reader().raw(seq).unwrap().proto, "HTTP/1.1");
    // (A connection of its own: the profile's HTTP/2 connection cannot carry it. The request
    // before this one made none: it went over the connection the plain client had.)
    let visits = site.visits();
    assert_eq!(visits.len(), 5);
    assert!(visits[4].head.as_deref().is_some_and(|head| head.starts_with("GET /h1 HTTP/1.1\r\n")), "{:?}", visits[4]);
    assert_eq!(visits[4].hello.alpn(), ["http/1.1"]);
}

#[test]
fn a_recorded_exchange_becomes_the_request_as_the_client_sent_it() {
    let record = |proto: &str, pairs: &[(&str, &str)]| -> geist_core::session::RawExchange {
        serde_json::from_value(json!({
            "seq": 7, "start": "2026-11-30T10:00:00.000Z", "headers_at": null, "end": null, "client": "127.0.0.1:5", "host": "a.test",
            "method": "POST", "url": "https://a.test/p?q=1", "proto": proto, "upstream": "mirror",
            "req_headers": pairs.iter().map(|(name, value)| json!([name, value])).collect::<Vec<_>>(), "req_headers_normalised": false,
            "status": 0, "res_headers": [], "res_headers_normalised": true, "req_bytes": 2, "res_bytes": 0,
            "outcome": "complete", "error": null, "notes": [],
        }))
        .unwrap()
    };
    let h2 = replay::from_record(&record("HTTP/2.0", &[(":method", "POST"), (":authority", "a.test"), (":scheme", "https"), (":path", "/p?q=1"), ("x-b", "2"), ("x-a", "1")]), b"hi".to_vec());
    // Every line as recorded, in its order: the pseudo-headers too, which method and URL repeat.
    let lines = headers(&[(":method", "POST"), (":authority", "a.test"), (":scheme", "https"), (":path", "/p?q=1"), ("x-b", "2"), ("x-a", "1")]);
    assert_eq!(h2, ComposeRequest { method: "POST".into(), url: "https://a.test/p?q=1".into(), headers: lines, body: b"hi".to_vec(), proto: Some("h2".into()) });
    let h1 = replay::from_record(&record("HTTP/1.0", &[("Host", "a.test"), ("X-B", "2")]), Vec::new());
    assert_eq!((h1.proto.as_deref(), h1.headers), (Some("http/1.1"), headers(&[("Host", "a.test"), ("X-B", "2")])));

    // The control command's JSON and back; a value that is not text survives as base64.
    let mut request = h2.clone();
    request.headers.push(Header::new("x-bytes", &[0xff, 0xfe]));
    request.body = vec![0, 159, 146, 150];
    let json = request.to_json();
    assert_eq!(json["headers"][6], json!(["x-bytes", {"base64": "//4="}]));
    assert_eq!(json["body_b64"], "AJ+Slg==");
    assert_eq!(ComposeRequest::from_json(&json).unwrap(), request);
    assert_eq!(ComposeRequest::from_json(&json!({"method": "GET", "url": "http://a.test/"})).unwrap().headers, Vec::new());
    for (bad, names) in [(json!({"url": "http://a.test/"}), "method"), (json!({"method": "GET"}), "url"), (json!({"method": "GET", "url": "http://a/", "headers": [["one"]]}), "headers"), (json!({"method": "GET", "url": "http://a/", "body_b64": "***"}), "body_b64"), (json!("GET"), "object")] {
        let error = ComposeRequest::from_json(&bad).unwrap_err();
        assert!(error.contains(names), "{bad}: {error}");
    }

    assert_eq!(ReplayIdentity::parse(None), Ok(ReplayIdentity::Recorded));
    assert_eq!(ReplayIdentity::parse(Some("mirror:12")), Ok(ReplayIdentity::MirrorOf(12)));
    assert_eq!(ReplayIdentity::parse(Some("profile:chrome_149")), Ok(ReplayIdentity::Profile("chrome_149".into())));
    assert_eq!(ReplayIdentity::parse(Some("plain")), Ok(ReplayIdentity::Plain));
    for bad in ["", "mirror", "mirror:x", "profile:", "chrome_149"] {
        let error = ReplayIdentity::parse(Some(bad)).unwrap_err();
        assert!(error.contains("mirror:CONN") && error.contains("profile:NAME") && error.contains("plain"), "{bad:?}: {error}");
    }
}

struct ControlClient {
    lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    write: tokio::net::unix::OwnedWriteHalf,
}

impl ControlClient {
    async fn connect(path: &Path) -> ControlClient {
        let (read, write) = UnixStream::connect(path).await.unwrap().into_split();
        ControlClient { lines: BufReader::new(read).lines(), write }
    }

    async fn ask(&mut self, command: Value) -> Value {
        self.write.write_all(format!("{command}\n").as_bytes()).await.unwrap();
        let line = tokio::time::timeout(Duration::from_secs(20), self.lines.next_line()).await.expect("the control socket is silent").unwrap();
        serde_json::from_str(&line.expect("closed without a reply")).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_control_socket_answers_with_the_new_numbers_and_with_errors_one_can_act_on() {
    let origin = origin_raw_h1();
    let mut path = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
    })
    .await;
    let mut control = ControlClient::connect(&path).await;
    let compose = |url: &str, identity: Value| json!({"cmd": "compose", "request": {"method": "POST", "url": url, "headers": [["X-A", "1"], ["Content-Length", "2"]], "body_b64": "aGk=", "proto": null}, "identity": identity});

    // `compose` answers with the number of the exchange it began.
    let reply = control.ask(compose(&origin.url("/c"), json!("plain"))).await;
    assert_eq!(reply, json!({"ok": true, "seq": 1}));
    proxy.entries(1).await;
    let seen = origin.seen();
    assert_eq!((head_text(&seen[0]).lines().next().unwrap(), seen[0].body.as_slice()), ("POST /c HTTP/1.1", &b"hi"[..]));
    assert_eq!(proxy.reader().raw(1).unwrap().client, "compose");

    // `repeat` answers with all of them, in the order they began; what is not said is 1, 1, 0.
    let reply = control.ask(json!({"cmd": "repeat", "seq": 1, "count": 2, "concurrency": 2, "delay_ms": 0})).await;
    assert_eq!(reply, json!({"ok": true, "seqs": [2, 3]}));
    assert_eq!(control.ask(json!({"cmd": "repeat", "seq": 1})).await, json!({"ok": true, "seqs": [4]}));
    proxy.entries(4).await;
    assert_eq!(origin.seen().len(), 4);
    assert_eq!(proxy.reader().raw(4).unwrap().repeat_of, Some(1));

    // A composed request can name the exchange whose client it wants to be.
    let mut from = compose(&origin.url("/from"), Value::Null);
    from["from"] = 1.into();
    assert_eq!(control.ask(from).await, json!({"ok": true, "seq": 5}));
    proxy.entries(5).await;
    assert_eq!((proxy.reader().raw(5).unwrap().client.as_str(), proxy.reader().raw(5).unwrap().repeat_of), ("compose", None));

    let failed = |reply: Value| {
        assert_eq!(reply["ok"], false, "{reply}");
        assert!(reply.get("seq").is_none() && reply.get("seqs").is_none(), "{reply}");
        reply["error"].as_str().expect("no error text").to_string()
    };
    let error = failed(control.ask(json!({"cmd": "repeat", "seq": 99})).await);
    assert!(error.contains("no exchange 99"), "{error}");
    let error = failed(control.ask(json!({"cmd": "repeat"})).await);
    assert!(error.contains("\"seq\""), "{error}");
    let error = failed(control.ask(json!({"cmd": "repeat", "seq": 1, "count": "many"})).await);
    assert!(error.contains("\"count\""), "{error}");
    let error = failed(control.ask(json!({"cmd": "repeat", "seq": 1, "count": 1001})).await);
    assert!(error.contains("1000"), "{error}");
    let error = failed(control.ask(json!({"cmd": "repeat", "seq": 1, "concurrency": 64})).await);
    assert!(error.contains("32"), "{error}");
    let error = failed(control.ask(compose("not a url", json!("plain"))).await);
    assert!(error.contains("URL") && error.contains("not a url"), "{error}");
    let error = failed(control.ask(compose(&origin.url("/c"), json!("profile:nope_1"))).await);
    assert!(error.contains("unknown profile") && error.contains("nope_1"), "{error}");
    let error = failed(control.ask(compose(&origin.url("/c"), json!("someone"))).await);
    assert!(error.contains("mirror:CONN"), "{error}");
    let error = failed(control.ask(compose(&origin.url("/c"), json!("mirror:9"))).await);
    assert!(error.contains("connection 9"), "{error}");
    let error = failed(control.ask(json!({"cmd": "compose", "identity": "plain"})).await);
    assert!(error.contains("\"request\""), "{error}");
    let mut missing = compose(&origin.url("/c"), Value::Null);
    missing["from"] = 99.into();
    let error = failed(control.ask(missing).await);
    assert!(error.contains("no exchange 99"), "{error}");

    // With recording off the result could not be shown: refused, and said why.
    assert_eq!(control.ask(json!({"cmd": "record", "on": false})).await["recording"], false);
    for command in [json!({"cmd": "repeat", "seq": 1}), compose(&origin.url("/c"), json!("plain"))] {
        let error = failed(control.ask(command).await);
        assert!(error.contains("recording is off"), "{error}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(origin.seen().len(), 5);
    assert_eq!(proxy.reader().entries().unwrap().len(), 5);
}
