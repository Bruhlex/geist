//! The rules, judged where they count: at the site (what left) and at the client (what was
//! delivered), over HTTP/1 and HTTP/2, and in the record (which rule, and both sides of
//! every change).

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use geist_core::rules::Rules;
use geist_core::{Config, Control, Proxy};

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

fn rules_file(proxy: &TestProxy) -> PathBuf {
    proxy.tmp.path().join("rules.json")
}

/// `request` on a new connection to the proxy; everything it answers until it closes.
async fn raw_bytes(proxy: &TestProxy, request: &[u8]) -> Vec<u8> {
    let mut tcp = TcpStream::connect(proxy.addr).await.unwrap();
    tcp.write_all(request).await.unwrap();
    read_to_close(&mut tcp).await
}

/// A GET for `path` of `origin` as a client of the proxy writes it, with `extra` header lines.
fn get(origin: &RawOrigin, path: &str, extra: &str) -> String {
    format!("GET {} HTTP/1.1\r\nHost: {}\r\n{extra}\r\n", origin.url(path), origin.authority())
}

async fn h1(proxy: &TestProxy, request: &str) -> RawResponse {
    raw_exchange(proxy.addr, request.split(' ').next().unwrap(), request.as_bytes()).await
}

/// One HTTP/2 connection through the proxy to `origin`, made by hand so that it is one.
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

/// A response over HTTP/2: status, headers in order, body.
type H2Answer = (u16, Vec<(String, String)>, Vec<u8>);

async fn h2_get(send: &h2::client::SendRequest<Bytes>, origin: &TlsOrigin, path: &str, headers: &[(&str, &str)]) -> Result<H2Answer, h2::Error> {
    let mut request = http::Request::builder().method("GET").uri(origin.url(path));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut send = send.clone().ready().await?;
    let (response, _) = send.send_request(request.body(()).unwrap(), true)?;
    let response = tokio::time::timeout(Duration::from_secs(20), response).await.expect("no answer over HTTP/2 in 20 s")?;
    let status = response.status().as_u16();
    let headers = response.headers().iter().map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let mut recv = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        let _ = recv.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
    }
    Ok((status, headers, body))
}

fn value_of<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn raw_json(proxy: &TestProxy, seq: u64) -> Value {
    serde_json::from_str(&proxy.reader().raw_json(seq).unwrap()).unwrap()
}

fn index_text(proxy: &TestProxy) -> String {
    std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap()
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// What a site answers that a cache could keep and a browser would remember.
const CACHEABLE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nETag: \"v1\"\r\nLast-Modified: Sat, 01 Jan 2000 00:00:00 GMT\r\nExpires: Sun, 01 Jan 2040 00:00:00 GMT\r\nCache-Control: public, max-age=600\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; HttpOnly\r\nContent-Length: 2\r\n\r\nok";

/// A rule of every kind, none switched on.
fn all_off() -> Value {
    json!({"version": 1,
        "block": [{"on": false, "match": {}, "action": "drop"}],
        "map_local": [{"on": false, "match": {}, "path": "/nonexistent"}],
        "map_remote": [{"on": false, "match": {}, "to": "http://127.0.0.1:9"}],
        "rewrite": [{"on": false, "match": {}, "steps": [{"where": "request", "what": "header", "op": "set", "name": "X-Changed", "value": "1"}]}],
        "breakpoints": [{"on": false, "match": {}}],
        "no_caching": {"on": false, "match": [{}]},
        "block_cookies": {"on": false, "match": []}})
}

#[tokio::test(flavor = "multi_thread")]
async fn no_rules_changes_nothing() {
    let origin = origin_raw_h1();
    origin.respond_with(CACHEABLE);
    let tls = origin_tls(&["h2", "http/1.1"]);
    let trust = |cfg: &mut Config| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone());
    // No rule file at all, an empty one, and one whose every rule is switched off.
    let proxies = [start_proxy(&trust).await, proxy_with(json!({"version": 1}), &trust).await, proxy_with(all_off(), &trust).await];

    let auth = origin.authority();
    let lines = "X-Zebra: 1\r\nCookie: k=v\r\nIf-None-Match: \"v0\"\r\nIf-Modified-Since: Sat, 01 Jan 2000 00:00:00 GMT\r\ncache-control: max-age=0\r\nAccept: */*\r\n";
    let get_a = format!("GET {} HTTP/1.1\r\nHost: {auth}\r\n{lines}Connection: close\r\n\r\n", origin.url("/a?x=1"));
    let post_b = format!("POST {} HTTP/1.1\r\nHost: {auth}\r\nContent-Type: text/plain\r\nCookie: k=v\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello", origin.url("/b"));
    let mut answers = Vec::new();
    let mut h2_answers = Vec::new();
    for proxy in &proxies {
        answers.push((raw_bytes(proxy, get_a.as_bytes()).await, raw_bytes(proxy, post_b.as_bytes()).await));
        let send = h2_connection(proxy, &tls).await;
        h2_answers.push(h2_get(&send, &tls, "/h2?x=1", &[("cookie", "k=v"), ("if-none-match", "\"v0\""), ("x-zebra", "1")]).await.unwrap());
        proxy.entries(3).await;
    }

    // At the site: the bytes of every head are the client's, whichever proxy they came through.
    let seen = origin.seen();
    assert_eq!(seen.len(), 6);
    let expected_get = format!("GET /a?x=1 HTTP/1.1\r\nHost: {auth}\r\n{lines}\r\n");
    let expected_post = format!("POST /b HTTP/1.1\r\nHost: {auth}\r\nContent-Type: text/plain\r\nCookie: k=v\r\nContent-Length: 5\r\n\r\n");
    for (i, pair) in seen.chunks(2).enumerate() {
        assert_eq!(String::from_utf8_lossy(&pair[0].head), expected_get, "proxy {i}");
        assert_eq!((String::from_utf8_lossy(&pair[1].head).into_owned(), pair[1].body.as_slice()), (expected_post.clone(), &b"hello"[..]), "proxy {i}");
    }
    let seen_h2 = tls.seen();
    assert_eq!(seen_h2.len(), 3);
    for one in &seen_h2 {
        assert_eq!((one.target.as_str(), &one.headers), ("/h2?x=1", &seen_h2[0].headers));
        assert_eq!((one.header("cookie"), one.header("if-none-match")), (Some(&b"k=v"[..]), Some(&b"\"v0\""[..])));
    }

    // At the client: the same bytes from each, with all the site said.
    let text = String::from_utf8_lossy(&answers[0].0).to_ascii_lowercase();
    for kept in ["etag: \"v1\"", "last-modified: ", "expires: sun, 01 jan 2040", "cache-control: public, max-age=600", "set-cookie: a=1; path=/", "set-cookie: b=2; httponly"] {
        assert!(text.contains(kept), "{kept:?} is missing from {text}");
    }
    assert!(answers.iter().all(|pair| *pair == answers[0]), "{answers:?}");
    assert!(h2_answers.iter().all(|answer| *answer == h2_answers[0]), "{h2_answers:?}");
    assert_eq!((h2_answers[0].0, h2_answers[0].2.as_slice()), (200, &b"ok"[..]));

    // In the record: nothing says a rule was there.
    let keys = |proxy: &TestProxy, seq: u64| raw_json(proxy, seq).as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    for proxy in &proxies {
        for seq in 1..=3 {
            assert_eq!(keys(proxy, seq), keys(&proxies[0], seq));
            let raw = raw_json(proxy, seq);
            assert!(raw.get("rules").is_none() && raw.get("sent").is_none() && raw.get("delivered").is_none(), "{raw}");
            let text = proxy.reader().detail(seq).unwrap();
            assert!(!text.contains("\nrules: ") && !text.contains("AS SENT") && !text.contains("AS DELIVERED"), "{text}");
        }
        assert!(!index_text(proxy).contains("\"rules\""), "{}", index_text(proxy));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn block_answers_403_and_the_site_sees_nothing() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2", "http/1.1"]);
    let rules = json!({"version": 1, "block": [{"on": false, "match": {}}, {"match": {"host": "127.0.0.1", "path": "/ads/*"}, "action": "403"}]});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;

    // HTTP/1: answered by the proxy, and the connection serves the next request.
    let mut client = proxy.connect().await;
    client.write_all(get(&origin, "/ads/banner.js?x=1", "Cookie: k=v\r\n").as_bytes()).await.unwrap();
    let blocked = read_response(&mut client, "GET").await.unwrap();
    assert_eq!((blocked.status, blocked.header("content-type").as_deref(), blocked.header("connection")), (403, Some("text/plain; charset=utf-8"), None), "{}", blocked.head);
    let said = String::from_utf8(blocked.body.clone()).unwrap();
    assert!(said.starts_with("geist: blocked by rule block#1") && said.contains("not sent to the site"), "{said}");
    assert_eq!(blocked.header("content-length"), Some(blocked.body.len().to_string()));
    // A HEAD gets the head alone.
    client.write_all(get(&origin, "/ads/banner.js", "").replacen("GET", "HEAD", 1).as_bytes()).await.unwrap();
    let head = read_response(&mut client, "HEAD").await.unwrap();
    assert_eq!((head.status, head.header("content-length"), head.body.len()), (403, blocked.header("content-length"), 0));
    client.write_all(get(&origin, "/fine", "").as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut client, "GET").await.unwrap().status, 200);
    // A request with a body is answered without its body being read, and the connection ends.
    let post = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\nhello", origin.url("/ads/collect"), origin.authority());
    let answer = String::from_utf8(raw_bytes(&proxy, post.as_bytes()).await).unwrap();
    assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n") && answer.contains("\r\nconnection: close\r\n") && answer.contains("block#1"), "{answer}");

    let seen = origin.seen();
    assert_eq!(seen.iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/fine"], "the site saw a blocked request");

    // HTTP/2: the same answer on the stream, the others go on.
    let send = h2_connection(&proxy, &tls).await;
    let (status, headers, body) = h2_get(&send, &tls, "/ads/pixel", &[]).await.unwrap();
    assert_eq!((status, value_of(&headers, "content-type")), (403, Some("text/plain; charset=utf-8")));
    assert!(String::from_utf8_lossy(&body).contains("blocked by rule block#1"), "{body:?}");
    assert_eq!(h2_get(&send, &tls, "/fine", &[]).await.unwrap().0, 200);
    assert_eq!(tls.seen().iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/fine"]);

    // The record: the proxy's answer, the rule, and that nothing went to the site.
    proxy.entries(6).await;
    for seq in [1, 2, 4, 5] {
        let raw = proxy.reader().raw(seq).unwrap();
        assert_eq!((raw.status, raw.outcome.as_str(), &raw.rules, &raw.sent, &raw.remote_addr), (403, "complete", &strings(&["block#1"]), &None, &None), "exchange {seq}");
        assert!(raw.notes.iter().any(|note| note.contains("block#1") && note.contains("nothing was sent to the site")), "{:?}", raw.notes);
    }
    assert_eq!((proxy.reader().raw(1).unwrap().res_bytes, proxy.reader().raw(2).unwrap().res_bytes), (blocked.body.len() as u64, 0));
    assert_eq!(proxy.reader().raw(3).unwrap().rules, Vec::<String>::new());
    let text = proxy.reader().detail(1).unwrap();
    assert!(text.contains("\nrules: block#1\n") && text.contains("\n<<< RESPONSE") && text.contains("blocked by rule block#1"), "{text}");
    let line = index_text(&proxy).lines().find(|l| l.contains("\"kind\":\"http\"") && l.contains("\"seq\":1,")).unwrap().to_string();
    assert!(line.contains("\"status\":403") && line.contains("\"rules\":[\"block#1\"]"), "{line}");
}

#[tokio::test(flavor = "multi_thread")]
async fn block_drop_closes_without_an_answer() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2", "http/1.1"]);
    let rules = json!({"version": 1, "block": [{"match": {"path": "/track*"}, "action": "drop"}]});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;

    // HTTP/1: not a byte, then the end of the connection.
    assert_eq!(raw_bytes(&proxy, get(&origin, "/track?id=7", "").as_bytes()).await, b"");
    assert_eq!(h1(&proxy, &get(&origin, "/fine", "")).await.status, 200);

    // HTTP/2: the stream is reset, the connection and its other streams are not.
    let send = h2_connection(&proxy, &tls).await;
    let error = h2_get(&send, &tls, "/track/2", &[]).await.unwrap_err();
    assert_eq!(error.reason(), Some(h2::Reason::CANCEL), "{error}");
    assert_eq!(h2_get(&send, &tls, "/fine", &[]).await.unwrap().0, 200);

    assert_eq!(origin.seen().iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/fine"]);
    assert_eq!(tls.seen().iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/fine"]);
    proxy.entries(4).await;
    for seq in [1, 3] {
        let raw = proxy.reader().raw(seq).unwrap();
        assert_eq!((raw.status, raw.outcome.as_str(), &raw.rules), (0, "failed", &strings(&["block#0"])), "exchange {seq}");
        let error = raw.error.unwrap_or_default();
        assert!(error.contains("block#0") && error.contains("without an answer") && error.contains("nothing was sent to the site"), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_passthrough_host_gets_no_tunnel() {
    let (blocked, named) = (origin_tls(&["http/1.1"]), origin_tls(&["http/1.1"]));
    // The first rule asks for a host and a port and nothing else; the second for a path,
    // which nobody can see in a tunnel that is not read.
    let rules = json!({"version": 1, "block": [
        {"match": {"host": "127.0.0.1", "port": blocked.addr.port()}},
        {"match": {"host": "127.0.0.1", "port": named.addr.port(), "path": "/secret"}}]});
    let proxy = proxy_with(rules, |cfg| cfg.passthrough = vec!["127.0.0.1".to_string()]).await;

    let tcp = connect_through(proxy.addr, &blocked.authority()).await;
    let refused = tls_connect(tcp, &blocked.root_pem, "127.0.0.1", &["http/1.1"]).await;
    assert!(refused.is_err(), "a handshake came about through a tunnel that is blocked");

    // The tunnel a rule merely names is passed through as ever: the site's own certificate.
    let tcp = connect_through(proxy.addr, &named.authority()).await;
    let mut tls = tls_connect(tcp, &named.root_pem, "127.0.0.1", &["http/1.1"]).await.expect("the tunnel that is not blocked");
    tls.write_all(b"GET /secret HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut reader = BufReader::new(tls);
    assert_eq!(read_response(&mut reader, "GET").await.unwrap().status, 200);
    drop(reader);

    let entries = proxy.entries(2).await;
    let reason = |origin: &TlsOrigin| entries.iter().find(|e| e.json["host"] == origin.authority().as_str()).unwrap_or_else(|| panic!("{entries:?}")).json["reason"].as_str().unwrap().to_string();
    assert!(entries.iter().all(|e| e.kind == "tunnel"), "{entries:?}");
    let said = reason(&blocked);
    assert!(said.starts_with("passthrough; blocked by rule block#0") && said.contains("not opened"), "{said}");
    let said = reason(&named);
    assert!(said.starts_with("passthrough; ") && said.contains("block#1") && said.contains("not applied") && !said.contains("blocked by"), "{said}");
    assert_eq!((blocked.connections(), named.connections()), (0, 1), "the blocked site was connected to");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_caching_strips_validators_and_marks_the_response() {
    let origin = origin_raw_h1();
    origin.respond_with(CACHEABLE);
    let tls = origin_tls(&["h2", "http/1.1"]);
    let rules = json!({"version": 1, "no_caching": {"on": true, "match": [{"path": "/fresh/*"}]}});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let conditional = "If-None-Match: \"v0\"\r\nCache-Control: max-age=0\r\nIf-Modified-Since: Sat, 01 Jan 2000 00:00:00 GMT\r\nAccept: */*\r\n";

    let res = h1(&proxy, &get(&origin, "/fresh/app.js", conditional)).await;
    // The site is asked unconditionally, and for a fresh answer; the rest is as the client sent it.
    let seen = origin.seen();
    assert_eq!(seen[0].lines(), [format!("Host: {}", origin.authority()), "Cache-Control: no-cache".to_string(), "Accept: */*".to_string(), "Pragma: no-cache".to_string()]);
    // The client gets nothing to cache by.
    assert_eq!(res.status, 200);
    assert_eq!((res.header("etag"), res.header("last-modified"), res.header("expires").as_deref(), res.header("cache-control").as_deref()), (None, None, Some("0"), Some("no-cache")), "{}", res.head);
    assert_eq!((res.header("content-type").as_deref(), res.header("set-cookie").as_deref(), res.body.as_slice()), (Some("text/plain"), Some("a=1; Path=/"), &b"ok"[..]));
    assert_eq!(res.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("cache-control") || h.name.eq_ignore_ascii_case("expires")).count(), 2, "{}", res.head);

    // A request the switch is not for is not touched.
    let res = h1(&proxy, &get(&origin, "/stale/app.js", conditional)).await;
    assert_eq!(origin.seen()[1].lines()[1..], ["If-None-Match: \"v0\"", "Cache-Control: max-age=0", "If-Modified-Since: Sat, 01 Jan 2000 00:00:00 GMT", "Accept: */*"]);
    assert_eq!((res.header("etag").as_deref(), res.header("cache-control").as_deref()), (Some("\"v1\""), Some("public, max-age=600")));

    // HTTP/2: the same on both sides, in lower case.
    let send = h2_connection(&proxy, &tls).await;
    let (status, headers, _) = h2_get(&send, &tls, "/fresh/2", &[("if-none-match", "\"v0\""), ("if-modified-since", "x"), ("accept", "*/*")]).await.unwrap();
    assert_eq!((status, value_of(&headers, "cache-control"), value_of(&headers, "expires")), (200, Some("no-cache"), Some("0")), "{headers:?}");
    let seen = &tls.seen()[0];
    assert_eq!((seen.header("if-none-match"), seen.header("if-modified-since"), seen.header("cache-control"), seen.header("pragma"), seen.header("accept")), (None, None, Some(&b"no-cache"[..]), Some(&b"no-cache"[..]), Some(&b"*/*"[..])));
    let (_, headers, _) = h2_get(&send, &tls, "/stale/2", &[("if-none-match", "\"v0\"")]).await.unwrap();
    assert_eq!((value_of(&headers, "cache-control"), tls.seen()[1].header("if-none-match")), (None, Some(&b"\"v0\""[..])));

    proxy.entries(4).await;
    let rules_of = |seq: u64| proxy.reader().raw(seq).unwrap().rules;
    assert_eq!((rules_of(1), rules_of(2), rules_of(3), rules_of(4)), (strings(&["no_caching"]), Vec::new(), strings(&["no_caching"]), Vec::new()));
}

#[tokio::test(flavor = "multi_thread")]
async fn block_cookies_strips_both_directions() {
    let origin = origin_raw_h1();
    origin.respond_with(CACHEABLE);
    let tls = origin_tls(&["h2", "http/1.1"]);
    let rules = json!({"version": 1, "block_cookies": {"on": true, "match": [{"host": "127.0.0.1", "path": "/private/*"}]}});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let lines = "X-First: 1\r\nCookie: session=abc\r\nAccept: */*\r\ncookie: other=1\r\n";

    let res = h1(&proxy, &get(&origin, "/private/account", lines)).await;
    assert_eq!(origin.seen()[0].lines(), [format!("Host: {}", origin.authority()), "X-First: 1".to_string(), "Accept: */*".to_string()]);
    assert_eq!((res.status, res.header("set-cookie"), res.header("etag").as_deref(), res.body.as_slice()), (200, None, Some("\"v1\""), &b"ok"[..]), "{}", res.head);

    // Outside what the switch is for, cookies pass both ways.
    let res = h1(&proxy, &get(&origin, "/public", lines)).await;
    assert_eq!(origin.seen()[1].lines().len(), 5);
    assert_eq!(res.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("set-cookie")).count(), 2, "{}", res.head);

    let send = h2_connection(&proxy, &tls).await;
    assert_eq!(h2_get(&send, &tls, "/private/2", &[("cookie", "session=abc"), ("accept", "*/*")]).await.unwrap().0, 200);
    assert_eq!(h2_get(&send, &tls, "/public/2", &[("cookie", "session=abc")]).await.unwrap().0, 200);
    let seen = tls.seen();
    assert_eq!((seen[0].header("cookie"), seen[0].header("accept"), seen[1].header("cookie")), (None, Some(&b"*/*"[..]), Some(&b"session=abc"[..])));

    proxy.entries(4).await;
    let rules_of = |seq: u64| proxy.reader().raw(seq).unwrap().rules;
    assert_eq!((rules_of(1), rules_of(2), rules_of(3), rules_of(4)), (strings(&["block_cookies"]), Vec::new(), strings(&["block_cookies"]), Vec::new()));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_record_keeps_original_and_changed_and_names_the_rule() {
    let origin = origin_raw_h1();
    origin.respond_with(CACHEABLE);
    let rules = json!({"version": 1, "block": [{"match": {"path": "/ads/*"}}], "no_caching": {"on": true}, "block_cookies": {"on": true}});
    let proxy = proxy_with(rules, |cfg| cfg.api = Some("127.0.0.1:0".parse().unwrap())).await;
    let auth = origin.authority();

    let res = h1(&proxy, &get(&origin, "/page?x=1", "Cookie: k=v\r\nIf-None-Match: \"v0\"\r\nAccept: */*\r\n")).await;
    assert_eq!(res.status, 200);
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 403);
    proxy.entries(2).await;

    // raw/NNNNNN.json: the client's request and the site's response as they were, and
    // beside them what left and what was delivered.
    let raw = proxy.reader().raw(1).unwrap();
    let pairs = |headers: &[geist_core::http1::Header]| headers.iter().map(|h| format!("{}: {}", h.name, String::from_utf8_lossy(&h.value))).collect::<Vec<_>>();
    assert_eq!(raw.rules, ["no_caching", "block_cookies"]);
    assert_eq!((raw.method.as_str(), raw.url.as_str()), ("GET", origin.url("/page?x=1").as_str()));
    assert_eq!(pairs(&raw.req_headers), [format!("Host: {auth}"), "Cookie: k=v".into(), "If-None-Match: \"v0\"".into(), "Accept: */*".into()]);
    let sent = raw.sent.as_ref().expect("the request that left differs from the client's");
    assert_eq!((sent.method.as_str(), sent.url.as_str()), ("GET", origin.url("/page?x=1").as_str()));
    assert_eq!(pairs(&sent.headers), [format!("Host: {auth}"), "Accept: */*".into(), "Cache-Control: no-cache".into(), "Pragma: no-cache".into()]);
    assert_eq!(origin.seen()[0].lines(), pairs(&sent.headers), "what the record says was sent is what the site received");
    assert_eq!(raw.status, 200);
    let site: Vec<String> = pairs(&raw.res_headers);
    assert!(site.contains(&"etag: \"v1\"".to_string()) && site.contains(&"set-cookie: a=1; Path=/".to_string()) && site.contains(&"cache-control: public, max-age=600".to_string()), "{site:?}");
    let delivered = raw.delivered.as_ref().expect("the response delivered differs from the site's");
    assert_eq!(delivered.status, 200);
    let got: Vec<String> = res.headers.iter().filter(|h| !h.name.eq_ignore_ascii_case("connection")).map(|h| format!("{}: {}", h.name, String::from_utf8_lossy(&h.value))).collect();
    assert_eq!(pairs(&delivered.headers), got, "what the record says was delivered is what the client got");
    assert!(!got.iter().any(|line| line.starts_with("set-cookie") || line.starts_with("etag")) && got.contains(&"cache-control: no-cache".to_string()), "{got:?}");

    // http/NNNNNN.txt: the changed version under its own heading, after the original.
    let text = proxy.reader().detail(1).unwrap();
    let at = |what: &str| text.find(what).unwrap_or_else(|| panic!("{what:?} is not in:\n{text}"));
    assert!(at("\nrules: no_caching, block_cookies\n") < at("\n>>> REQUEST ("));
    assert!(at("\n>>> REQUEST (") < at("\nCookie: k=v\n") && at("\nCookie: k=v\n") < at("\n>>> REQUEST AS SENT ("));
    assert!(at("\n>>> REQUEST AS SENT (") < at("\nPragma: no-cache\n") && at("\nPragma: no-cache\n") < at("\n<<< RESPONSE ("));
    assert!(at("\n<<< RESPONSE (") < at("\netag: \"v1\"\n") && at("\netag: \"v1\"\n") < at("\n<<< RESPONSE AS DELIVERED ("));
    assert!(at("\n<<< RESPONSE AS DELIVERED (") < at("\nexpires: 0\n"));
    assert_eq!(text.matches("Cookie: k=v").count(), 1, "the cookie is in the original only:\n{text}");

    // index.jsonl, and the Data API's entry.
    let index = index_text(&proxy);
    let line = index.lines().find(|l| l.contains("\"kind\":\"http\"") && l.contains("\"seq\":1,")).unwrap();
    assert!(line.contains("\"rules\":[\"no_caching\",\"block_cookies\"]"), "{line}");
    assert!(!index.lines().find(|l| l.contains("\"kind\":\"begin\"")).unwrap().contains("rules"));
    let api = proxy.running().api_addr().unwrap();
    let entry = |seq: u64| async move {
        let res = raw_exchange(api, "GET", format!("GET /sessions/active/entries/{seq:06}?bodies=0 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", api.port()).as_bytes()).await;
        assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
        serde_json::from_slice::<Value>(&res.body).unwrap()
    };
    let one = entry(1).await;
    let record = raw_json(&proxy, 1);
    assert_eq!((&one["rules"], &one["sent"], &one["delivered"]), (&json!(["no_caching", "block_cookies"]), &record["sent"], &record["delivered"]), "{one}");
    assert!(one["sent"]["headers"].as_array().unwrap().contains(&json!(["Pragma", "no-cache"])) && one["delivered"]["status"] == 200, "{one}");

    // An exchange a rule answered: the rule, a note that says nothing was sent, and no
    // second version of anything.
    let raw = proxy.reader().raw(2).unwrap();
    assert_eq!((raw.rules.as_slice(), &raw.sent, &raw.delivered, raw.status), (&strings(&["block#0"])[..], &None, &None, 403));
    assert!(raw.notes.iter().any(|note| note.contains("rule block#0 answered") && note.contains("403") && note.contains("nothing was sent to the site")), "{:?}", raw.notes);
    let two = entry(2).await;
    assert_eq!(two["rules"], json!(["block#0"]));
    assert!(two.get("sent").is_none() && two.get("delivered").is_none(), "{two}");
}

/// An upgrade (WebSocket) is sent by the proxy itself, not through the upstream client:
/// the block list holds for it all the same, and what else would have touched it is named.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_site_is_blocked_for_upgrades_too_and_other_rules_are_named_as_not_applied() {
    let echo = origin_upgrade_echo(false);
    let rules = json!({"version": 1, "block": [{"match": {"path": "/ads/*"}}, {"match": {"path": "/gone"}, "action": "drop"}], "block_cookies": {"on": true}});
    let proxy = proxy_with(rules, |_| {}).await;
    let upgrade = |path: &str| format!("GET http://{0}{path} HTTP/1.1\r\nHost: {0}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: k=v\r\n\r\n", echo.addr);

    let answer = String::from_utf8(raw_bytes(&proxy, upgrade("/ads/socket").as_bytes()).await).unwrap();
    assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n") && answer.contains("blocked by rule block#0") && answer.contains("\r\nconnection: close\r\n"), "{answer}");
    assert_eq!(raw_bytes(&proxy, upgrade("/gone").as_bytes()).await, b"");
    assert!(echo.heads().is_empty(), "a blocked upgrade reached the site: {:?}", echo.heads());

    let mut client = proxy.connect().await;
    client.write_all(upgrade("/socket").as_bytes()).await.unwrap();
    assert_eq!(read_response_head(&mut client).await.unwrap().0.status, 101);
    drop(client);
    proxy.entries(3).await;
    assert!(echo.heads()[0].contains("\r\nCookie: k=v\r\n"), "{:?}", echo.heads());
    let (blocked, dropped, passed) = (proxy.reader().raw(1).unwrap(), proxy.reader().raw(2).unwrap(), proxy.reader().raw(3).unwrap());
    assert_eq!((blocked.status, blocked.outcome.as_str(), blocked.rules.as_slice()), (403, "complete", &strings(&["block#0"])[..]));
    assert!(blocked.notes.iter().any(|note| note.contains("rule block#0 answered 403") && note.contains("nothing was sent to the site")), "{:?}", blocked.notes);
    assert_eq!((dropped.status, dropped.outcome.as_str(), dropped.rules.as_slice()), (0, "failed", &strings(&["block#1"])[..]));
    assert_eq!((passed.status, passed.rules.len(), &passed.sent), (101, 0, &None));
    assert!(passed.notes.iter().any(|note| note.starts_with("not applied: block_cookies")), "{:?}", passed.notes);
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

/// A proxy with `rules` and a control socket.
async fn controlled(rules: Value) -> (TestProxy, ControlClient) {
    let mut path = PathBuf::new();
    let proxy = proxy_with(rules, |cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
    })
    .await;
    let control = ControlClient::connect(&path).await;
    (proxy, control)
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_set_over_the_control_socket_applies_to_the_next_request() {
    let origin = origin_raw_h1();
    origin.respond_with(CACHEABLE);
    let (proxy, mut control) = controlled(json!({"version": 1})).await;

    // `get`: the rule set in force, every field of the file written out.
    let reply = control.ask(json!({"cmd": "rules", "op": "get"})).await;
    assert_eq!(reply, json!({"ok": true, "rules": Rules::default().to_json()}));
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 200);

    // `set`: in force for the next request, and in the file.
    let wanted = json!({"version": 1, "block": [{"match": {"path": "/ads/*"}}], "no_caching": {"on": true, "match": [{"path": "/slow*"}]}});
    assert_eq!(control.ask(json!({"cmd": "rules", "op": "set", "rules": wanted})).await, json!({"ok": true}));
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 403);
    assert_eq!(h1(&proxy, &get(&origin, "/fine", "")).await.status, 200);
    let now = Rules::from_json(&wanted).unwrap();
    assert_eq!(control.ask(json!({"cmd": "rules", "op": "get"})).await, json!({"ok": true, "rules": now.to_json()}));
    assert_eq!((Rules::load(&rules_file(&proxy)).unwrap(), proxy.running().rules()), (now.clone(), now));
    assert_eq!(proxy.running().rules_file(), rules_file(&proxy));

    // A request in flight finishes under the rules it began with: this one began while
    // No Caching was for it, and its response comes when the rules say otherwise.
    let request = get(&origin, "/slow/1", "If-None-Match: \"v0\"\r\n");
    let addr = proxy.addr;
    let in_flight = tokio::spawn(async move { raw_exchange(addr, "GET", request.as_bytes()).await });
    for _ in 0..200 {
        if origin.seen().iter().any(|s| s.target == "/slow/1") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(origin.seen().last().unwrap().header("if-none-match"), None, "the request left under No Caching");
    assert_eq!(control.ask(json!({"cmd": "rules", "op": "set", "rules": {"version": 1}})).await, json!({"ok": true}));
    let res = in_flight.await.unwrap();
    assert_eq!((res.header("etag"), res.header("cache-control").as_deref()), (None, Some("no-cache")), "{}", res.head);
    // And the next one under the new ones: none.
    let res = h1(&proxy, &get(&origin, "/slow/2", "If-None-Match: \"v0\"\r\n")).await;
    assert_eq!((res.header("etag").as_deref(), origin.seen().last().unwrap().header("if-none-match")), (Some("\"v1\""), Some(&b"\"v0\""[..])));
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 200);

    proxy.entries(6).await;
    let rules_of = |seq: u64| proxy.reader().raw(seq).unwrap().rules;
    assert_eq!((rules_of(1), rules_of(2), rules_of(3), rules_of(4), rules_of(5)), (Vec::new(), strings(&["block#0"]), Vec::new(), strings(&["no_caching"]), Vec::new()));

    // The same from inside the process, as the window's own proxy is driven.
    proxy.running().set_rules(Rules::from_json(&json!({"version": 1, "block": [{"match": {"path": "/fine"}, "action": "drop"}]})).unwrap()).unwrap();
    assert_eq!(raw_bytes(&proxy, get(&origin, "/fine", "").as_bytes()).await, b"");
    assert_eq!(control.ask(json!({"cmd": "rules", "op": "get"})).await["rules"]["block"][0]["action"], "drop");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_set_is_refused_whole_and_the_old_rules_stay() {
    let origin = origin_raw_h1();
    let old = json!({"version": 1, "block": [{"match": {"path": "/ads/*"}}]});
    let (proxy, mut control) = controlled(old.clone()).await;
    let on_disk = std::fs::read(rules_file(&proxy)).unwrap();
    let old_rules = Rules::from_json(&old).unwrap().to_json();

    let refused = |reply: Value| {
        assert_eq!(reply["ok"], false, "{reply}");
        reply["error"].as_str().unwrap_or_else(|| panic!("no error in {reply}")).to_string()
    };
    // One good rule and one that cannot be compiled: neither is taken.
    let good = json!({"match": {"path": "/fine"}});
    let huge = json!({"match": {}, "steps": [{"where": "response", "what": "body", "op": "replace", "find": "(?:\\w{200}){2000}", "regex": true, "value": ""}]});
    let error = refused(control.ask(json!({"cmd": "rules", "op": "set", "rules": {"version": 1, "block": [good], "rewrite": [{"match": {}, "steps": []}, huge]}})).await);
    assert!(error.starts_with("rewrite#1: step 0: ") && error.contains("too large"), "{error}");
    // A rule that is misspelled, a version from the future, a match that cannot work.
    let error = refused(control.ask(json!({"cmd": "rules", "op": "set", "rules": {"version": 1, "block": [good, {"match": {}, "acton": "drop"}]}})).await);
    assert!(error.starts_with("block#1: ") && error.contains("acton"), "{error}");
    assert!(refused(control.ask(json!({"cmd": "rules", "op": "set", "rules": {"version": 2, "block": [good]}})).await).contains("version 2"));
    let error = refused(control.ask(json!({"cmd": "rules", "op": "set", "rules": {"version": 1, "block": [good], "map_remote": [{"match": {"host": "a.test:80"}, "to": "http://b.test"}]}})).await);
    assert!(error.starts_with("map_remote#0: ") && error.contains("port"), "{error}");
    // A command that is not one.
    assert!(refused(control.ask(json!({"cmd": "rules", "op": "set"})).await).contains("\"rules\""));
    assert!(refused(control.ask(json!({"cmd": "rules"})).await).contains("\"op\""));
    assert!(refused(control.ask(json!({"cmd": "rules", "op": "clear"})).await).contains("\"op\""));
    // From inside the process likewise.
    let error = proxy.running().set_rules(Rules::from_json(&json!({"version": 1, "block": [good, {"match": {"scheme": "gopher"}}]})).unwrap()).unwrap_err();
    assert!(error.starts_with("block#1: "), "{error}");

    // The old rules are in force, in the proxy's answer and on disk.
    assert_eq!(control.ask(json!({"cmd": "rules", "op": "get"})).await, json!({"ok": true, "rules": old_rules}));
    assert_eq!(std::fs::read(rules_file(&proxy)).unwrap(), on_disk);
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 403);
    assert_eq!(h1(&proxy, &get(&origin, "/fine", "")).await.status, 200);

    // A set that cannot be written to the file is refused too, and changes nothing.
    std::fs::remove_file(rules_file(&proxy)).unwrap();
    std::fs::create_dir(rules_file(&proxy)).unwrap();
    std::fs::write(rules_file(&proxy).join("in-the-way"), b"").unwrap();
    let error = refused(control.ask(json!({"cmd": "rules", "op": "set", "rules": {"version": 1}})).await);
    assert!(error.contains("rules.json") && error.contains("not set"), "{error}");
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_rule_file_stops_the_start_with_the_rule_id() {
    let start = |dir: &Path, text: &str, named: bool| {
        let mut cfg = test_config(dir);
        cfg.session_dir = dir.join("session");
        let file = if named { dir.join("my-rules.json") } else { cfg.ca_dir.join("rules.json") };
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, text).unwrap();
        cfg.rules = named.then(|| file.clone());
        async move { (Proxy::start(cfg).await, file) }
    };
    let bad = r#"{"version":1,"block":[{"match":{"host":"a.test"}},{"match":{"host":"a.test:8443"}}]}"#;
    for named in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let (started, file) = start(tmp.path(), bad, named).await;
        let error = started.err().expect("the proxy started with a rule it cannot apply").to_string();
        assert!(error.contains(file.to_str().unwrap()) && error.contains("block#1: ") && error.contains("port"), "{error}");
        // Nothing was begun: no session, no CA made for a proxy that never ran.
        assert!(!tmp.path().join("session").exists() && !tmp.path().join("ca").join("ca.pem").exists(), "a start that failed left something behind");
    }
    // A file that is no JSON, one with a rule misspelled, one from a later version.
    for (text, says) in [("{\"version\":1,", "not JSON"), (r#"{"version":1,"map_local":[{"match":{},"pth":"/x"}]}"#, "map_local#0: "), (r#"{"version":3}"#, "version 3")] {
        let tmp = tempfile::tempdir().unwrap();
        let error = start(tmp.path(), text, true).await.0.err().expect("started").to_string();
        assert!(error.contains(says) && error.contains("my-rules.json"), "{text}: {error}");
    }

    // A good file in the configuration directory is what a plain start runs under; a
    // file that is named and not there yet is no rules, and is written when rules are set.
    let origin = origin_raw_h1();
    let tmp = tempfile::tempdir().unwrap();
    let (started, _) = start(tmp.path(), r#"{"version":1,"block":[{"match":{"path":"/ads/*"}}]}"#, false).await;
    let proxy = TestProxy { addr: started.as_ref().unwrap().http_addr(), running: Some(started.unwrap()), tmp };
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 403);
    assert_eq!(proxy.running().rules_file(), proxy.tmp.path().join("ca").join("rules.json"));

    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("later").join("rules.json");
    let mut cfg = test_config(tmp.path());
    cfg.rules = Some(file.clone());
    let running = Proxy::start(cfg).await.unwrap();
    let proxy = TestProxy { addr: running.http_addr(), running: Some(running), tmp };
    assert_eq!((proxy.running().rules(), file.exists()), (Rules::default(), false));
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 200);
    proxy.running().set_rules(Rules::from_json(&json!({"version": 1, "block_cookies": {"on": true}})).unwrap()).unwrap();
    assert!(Rules::load(&file).unwrap().block_cookies.on);
}

// ---- Map Local and Map Remote ----

#[path = "common/site.rs"]
mod site;

/// A request line for `path` of `origin` exactly as given: a client library would tidy a
/// path with `..` in it before sending, an attacker's would not.
fn raw_get(origin: &RawOrigin, path: &str) -> String {
    format!("GET http://{}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.authority(), origin.authority())
}

fn notes(proxy: &TestProxy, seq: u64) -> Vec<String> {
    proxy.reader().raw(seq).unwrap().notes
}

/// Every file of the session, read whole: what could have leaked into the record.
fn session_bytes(proxy: &TestProxy) -> Vec<u8> {
    fn walk(dir: &Path, into: &mut Vec<u8>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() { walk(&path, into) } else { into.extend(std::fs::read(&path).unwrap()) }
        }
    }
    let mut all = Vec::new();
    walk(&proxy.session_dir(), &mut all);
    all
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[tokio::test(flavor = "multi_thread")]
async fn map_local_serves_a_file_with_its_type() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2", "http/1.1"]);
    let files = tempfile::tempdir().unwrap();
    let file = |name: &str, content: &[u8]| {
        std::fs::write(files.path().join(name), content).unwrap();
        files.path().join(name).to_str().unwrap().to_string()
    };
    let big = noise(3 * 1024 * 1024 + 17);
    let rules = json!({"version": 1, "map_local": [
        {"match": {"path": "/app.js"}, "path": file("local-app.js", b"console.log('local')\n")},
        {"match": {"path": "/down"}, "path": file("maintenance.data", b"{\"down\":true}"), "status": 503, "content_type": "application/problem+json"},
        {"match": {"path": "/big*"}, "path": file("big.bin", &big)},
        {"match": {"path": "/empty"}, "path": file("empty.txt", b"")},
        {"on": false, "match": {"path": "/off"}, "path": file("off.txt", b"off")}]});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;

    // The file as it is, with the type of its name, and one connection for it all.
    let mut client = proxy.connect().await;
    client.write_all(get(&origin, "/app.js?v=7", "Cookie: k=v\r\n").as_bytes()).await.unwrap();
    let res = read_response(&mut client, "GET").await.unwrap();
    assert_eq!((res.status, res.body.as_slice()), (200, &b"console.log('local')\n"[..]), "{}", res.head);
    assert_eq!((res.header("content-type").as_deref(), res.header("content-length").as_deref(), res.header("cache-control").as_deref(), res.header("connection")), (Some("text/javascript; charset=utf-8"), Some("21"), Some("no-cache"), None));
    // HEAD: the head alone, with the length the body would have.
    client.write_all(get(&origin, "/app.js", "").replacen("GET", "HEAD", 1).as_bytes()).await.unwrap();
    let head = read_response(&mut client, "HEAD").await.unwrap();
    assert_eq!((head.status, head.header("content-length").as_deref(), head.body.len()), (200, Some("21"), 0));
    // The rule's status and type.
    client.write_all(get(&origin, "/down", "").as_bytes()).await.unwrap();
    let res = read_response(&mut client, "GET").await.unwrap();
    assert_eq!((res.status, res.header("content-type").as_deref(), res.body.as_slice()), (503, Some("application/problem+json"), &b"{\"down\":true}"[..]));
    client.write_all(get(&origin, "/empty", "").as_bytes()).await.unwrap();
    let res = read_response(&mut client, "GET").await.unwrap();
    assert_eq!((res.status, res.header("content-type").as_deref(), res.header("content-length").as_deref(), res.body.len()), (200, Some("text/plain; charset=utf-8"), Some("0"), 0));
    // A large file arrives whole (it is read as it is delivered), and a name without a
    // known extension is `application/octet-stream`.
    client.write_all(get(&origin, "/big", "").as_bytes()).await.unwrap();
    let res = read_response(&mut client, "GET").await.unwrap();
    assert_eq!((res.status, res.header("content-type").as_deref(), res.header("content-length"), res.body == big), (200, Some("application/octet-stream"), Some(big.len().to_string()), true));
    // A rule that is off, and a path no rule is for, go to the site.
    client.write_all(get(&origin, "/off", "").as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut client, "GET").await.unwrap().body, b"ok");
    assert_eq!(origin.seen().iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/off"], "a mapped request reached the site");
    // A request with a body is answered without it being read; the connection then ends.
    let post = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\nhello", origin.url("/app.js"), origin.authority());
    let answer = String::from_utf8(raw_bytes(&proxy, post.as_bytes()).await).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n") && answer.contains("\r\nconnection: close\r\n") && answer.ends_with("console.log('local')\n"), "{answer}");

    // HTTP/2: the same, the large one through the client's windows.
    let send = h2_connection(&proxy, &tls).await;
    let (status, headers, body) = h2_get(&send, &tls, "/app.js", &[]).await.unwrap();
    assert_eq!((status, value_of(&headers, "content-type"), value_of(&headers, "content-length"), body.as_slice()), (200, Some("text/javascript; charset=utf-8"), Some("21"), &b"console.log('local')\n"[..]));
    let (status, _, body) = h2_get(&send, &tls, "/big/2", &[]).await.unwrap();
    assert!(status == 200 && body == big, "{status}, {} bytes", body.len());
    let (status, headers, body) = h2_get(&send, &tls, "/empty", &[]).await.unwrap();
    assert_eq!((status, value_of(&headers, "content-length"), body.len()), (200, Some("0"), 0));
    assert!(tls.seen().is_empty(), "a mapped request reached the site");

    // The record: the rule, the file's bytes as the response, where they came from.
    proxy.entries(10).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.status, raw.outcome.as_str(), raw.rules.as_slice(), &raw.sent, &raw.remote_addr, raw.res_bytes), (200, "complete", &strings(&["map_local#0"])[..], &None, &None, 21));
    assert!(raw.notes.iter().any(|note| note.contains("rule map_local#0 answered 200") && note.contains("nothing was sent to the site")), "{:?}", raw.notes);
    assert!(raw.notes.iter().any(|note| note.contains("local-app.js")), "{:?}", raw.notes);
    assert_eq!(std::fs::read(proxy.reader().response_body_path(1)).unwrap(), b"console.log('local')\n");
    assert_eq!((proxy.reader().raw(2).unwrap().res_bytes, proxy.reader().raw(3).unwrap().status, proxy.reader().raw(3).unwrap().rules), (0, 503, strings(&["map_local#1"])));
    assert_eq!(std::fs::read(proxy.reader().response_body_path(5)).unwrap(), big);
    assert_eq!((proxy.reader().raw(9).unwrap().res_bytes, proxy.reader().raw(9).unwrap().rules), (big.len() as u64, strings(&["map_local#2"])));
}

#[tokio::test(flavor = "multi_thread")]
async fn map_local_serves_from_a_directory_by_the_rest_of_the_path() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2", "http/1.1"]);
    let files = tempfile::tempdir().unwrap();
    let site = files.path().join("site");
    std::fs::create_dir_all(site.join("css/themes")).unwrap();
    std::fs::write(site.join("index.html"), "<h1>local</h1>").unwrap();
    std::fs::write(site.join("css/site.css"), "body{}").unwrap();
    std::fs::write(site.join("css/themes/dark.css"), "body{color:#fff}").unwrap();
    std::fs::write(site.join("a b.txt"), "spaced").unwrap();
    std::fs::write(site.join("app-1a2b.js"), "hashed").unwrap();
    std::os::unix::fs::symlink("css/site.css", site.join("alias.css")).unwrap();
    let dir = site.to_str().unwrap();
    let rules = json!({"version": 1, "map_local": [
        {"match": {"path": "/static/*"}, "path": dir},
        {"match": {"path": "/assets/app-*.js"}, "path": dir},
        {"match": {"path": "/override/site.css"}, "path": site.join("css").to_str().unwrap()}]});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;

    let fetch = |path: &'static str| {
        let request = get(&origin, path, "");
        let addr = proxy.addr;
        async move { raw_exchange(addr, "GET", request.as_bytes()).await }
    };
    for (path, kind, body) in [
        // What follows the pattern's fixed part is looked up under the directory.
        ("/static/index.html", "text/html; charset=utf-8", "<h1>local</h1>"),
        ("/static/css/site.css?v=3", "text/css; charset=utf-8", "body{}"),
        ("/static/css/themes/dark.css", "text/css; charset=utf-8", "body{color:#fff}"),
        // A name is percent-decoded; a link that stays inside the directory is followed.
        ("/static/a%20b.txt", "text/plain; charset=utf-8", "spaced"),
        ("/static/alias.css", "text/css; charset=utf-8", "body{}"),
        // The fixed part is whole segments: the rest of the file's name is part of the name.
        ("/assets/app-1a2b.js", "text/javascript; charset=utf-8", "hashed"),
        ("/override/site.css", "text/css; charset=utf-8", "body{}"),
    ] {
        let res = fetch(path).await;
        assert_eq!((res.status, res.header("content-type").as_deref(), String::from_utf8_lossy(&res.body).as_ref()), (200, Some(kind), body), "{path}: {}", res.head);
    }
    // A directory is not listed, and no file is guessed for it.
    for path in ["/static/", "/static/css", "/static/css/", "/static/missing.css"] {
        let res = fetch(path).await;
        assert_eq!(res.status, 404, "{path}: {}", String::from_utf8_lossy(&res.body));
        assert!(!String::from_utf8_lossy(&res.body).contains("index.html") && !String::from_utf8_lossy(&res.body).contains("site.css"), "{path} was listed");
    }
    // What no rule is for goes to the site.
    assert_eq!(fetch("/other/index.html").await.body, b"ok");
    assert_eq!(origin.seen().len(), 1);

    let send = h2_connection(&proxy, &tls).await;
    let (status, headers, body) = h2_get(&send, &tls, "/static/css/themes/dark.css", &[]).await.unwrap();
    assert_eq!((status, value_of(&headers, "content-type"), body.as_slice()), (200, Some("text/css; charset=utf-8"), &b"body{color:#fff}"[..]));
    assert_eq!(h2_get(&send, &tls, "/static/css/", &[]).await.unwrap().0, 404);
    assert!(tls.seen().is_empty());
    proxy.entries(14).await;
    assert_eq!((proxy.reader().raw(6).unwrap().rules, proxy.reader().raw(7).unwrap().rules), (strings(&["map_local#1"]), strings(&["map_local#2"])));
}

#[tokio::test(flavor = "multi_thread")]
async fn map_local_never_leaves_its_directory() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2", "http/1.1"]);
    let files = tempfile::tempdir().unwrap();
    let site = files.path().join("site");
    std::fs::create_dir_all(site.join("css")).unwrap();
    std::fs::write(site.join("css/site.css"), "body{}").unwrap();
    // Beside the directory, not in it: what must never be served.
    const SECRET: &[u8] = b"-----BEGIN PRIVATE KEY----- hunter2 -----END PRIVATE KEY-----";
    std::fs::write(files.path().join("secret.txt"), SECRET).unwrap();
    std::fs::create_dir(files.path().join("private")).unwrap();
    std::fs::write(files.path().join("private/secret.txt"), SECRET).unwrap();
    // Links inside the directory that lead out of it: to a file, to a directory, by a
    // relative and by an absolute path.
    std::os::unix::fs::symlink("../secret.txt", site.join("link.txt")).unwrap();
    std::os::unix::fs::symlink(files.path().join("secret.txt"), site.join("abs.txt")).unwrap();
    std::os::unix::fs::symlink(files.path().join("private"), site.join("vault")).unwrap();
    std::os::unix::fs::symlink("..", site.join("up")).unwrap();
    let rules = json!({"version": 1, "map_local": [{"match": {"path": "/static/*"}, "path": site.to_str().unwrap()}]});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let abs = files.path().join("secret.txt");
    let abs = abs.to_str().unwrap();

    let refused = [
        "/static/../secret.txt".to_string(),
        "/static/css/../../secret.txt".to_string(),
        "/static/%2e%2e/secret.txt".to_string(),
        "/static/%2E%2E/secret.txt".to_string(),
        "/static/.%2e/secret.txt".to_string(),
        "/static/css/%2e%2e/%2e%2e/secret.txt".to_string(),
        "/static/%2e%2e%2fsecret.txt".to_string(),
        "/static/..%2fsecret.txt".to_string(),
        "/static/..%5csecret.txt".to_string(),
        "/static/link.txt".to_string(),
        "/static/abs.txt".to_string(),
        "/static/vault/secret.txt".to_string(),
        "/static/up/secret.txt".to_string(),
        "/static/css/site.css%00.txt".to_string(),
        "/static/%00".to_string(),
        "/static/css%2fsite.css".to_string(),
        // The absolute path, percent-encoded so that it is one segment.
        format!("/static/{}", abs.replace('/', "%2f")),
    ];
    for path in &refused {
        let answer = raw_bytes(&proxy, raw_get(&origin, path).as_bytes()).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{path} was answered:\n{text}");
        assert!(!contains(&answer, b"hunter2") && !text.contains(files.path().to_str().unwrap()), "{path} leaked:\n{text}");
    }
    // An absolute path written out is a path under the directory like any other: not there.
    let answer = raw_bytes(&proxy, raw_get(&origin, &format!("/static/{abs}")).as_bytes()).await;
    assert!(answer.starts_with(b"HTTP/1.1 404 ") && !contains(&answer, b"hunter2"), "{}", String::from_utf8_lossy(&answer));
    // What is inside is served, also right after a refusal — and what matters is where a
    // path ends, not how it gets there: a link out and a way back in ends inside.
    for path in ["/static/css/site.css", "/static/up/site/css/site.css"] {
        let answer = raw_bytes(&proxy, raw_get(&origin, path).as_bytes()).await;
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n") && answer.ends_with(b"body{}"), "{path}: {}", String::from_utf8_lossy(&answer));
    }

    // HTTP/2 the same.
    let send = h2_connection(&proxy, &tls).await;
    for path in ["/static/%2e%2e/secret.txt", "/static/link.txt", "/static/vault/secret.txt", "/static/a%00b"] {
        let (status, _, body) = h2_get(&send, &tls, path, &[]).await.unwrap();
        assert!(status == 403 && !contains(&body, b"hunter2"), "{path}: {status} {}", String::from_utf8_lossy(&body));
    }
    assert!(origin.seen().is_empty() && tls.seen().is_empty(), "a refused request was sent to the site instead");

    // The record says why, and holds nothing of the file either.
    proxy.entries(refused.len() + 3 + 4).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.status, raw.rules.as_slice()), (403, &strings(&["map_local#0"])[..]));
    assert!(raw.notes.iter().any(|note| note.contains("refused") && note.contains("..") && note.contains("nothing was opened")), "{:?}", raw.notes);
    assert!(notes(&proxy, 10).iter().any(|note| note.contains("refused") && note.contains("link.txt") && note.contains("leads out of")), "{:?}", notes(&proxy, 10));
    assert!(notes(&proxy, 15).iter().any(|note| note.contains("refused") && note.contains("NUL")), "{:?}", notes(&proxy, 15));
    assert!(!contains(&session_bytes(&proxy), b"hunter2"), "the secret is in the session");
}

#[tokio::test(flavor = "multi_thread")]
async fn map_local_missing_file_is_404() {
    let origin = origin_raw_h1();
    let files = tempfile::tempdir().unwrap();
    std::fs::create_dir(files.path().join("site")).unwrap();
    let gone = files.path().join("gone.json");
    let rules = json!({"version": 1, "map_local": [
        {"match": {"path": "/config.json"}, "path": gone.to_str().unwrap()},
        {"match": {"path": "/static/*"}, "path": files.path().join("site").to_str().unwrap()},
        {"match": {"path": "/nowhere/*"}, "path": files.path().join("no-such-dir").to_str().unwrap()}]});
    let proxy = proxy_with(rules, |_| {}).await;

    for path in ["/config.json", "/static/app.js", "/nowhere/app.js"] {
        let res = h1(&proxy, &get(&origin, path, "")).await;
        let said = String::from_utf8_lossy(&res.body).into_owned();
        assert_eq!((res.status, res.header("content-type").as_deref()), (404, Some("text/plain; charset=utf-8")), "{path}");
        // The client is told that there is nothing, not where on this machine there is nothing.
        assert!(said.starts_with("geist: Map Local") && !said.contains(files.path().to_str().unwrap()), "{said}");
    }
    assert!(origin.seen().is_empty(), "a request for a missing file went to the site");
    proxy.entries(3).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.status, raw.outcome.as_str(), raw.rules.as_slice()), (404, "complete", &strings(&["map_local#0"])[..]));
    // The record names the path that was looked for.
    assert!(raw.notes.iter().any(|note| note.contains("gone.json") && note.contains("not there")), "{:?}", raw.notes);
    assert!(notes(&proxy, 2).iter().any(|note| note.contains("app.js") && note.contains("not there")), "{:?}", notes(&proxy, 2));
    assert!(notes(&proxy, 3).iter().any(|note| note.contains("no-such-dir")), "{:?}", notes(&proxy, 3));

    // The file appears: the next request has it. Nothing was remembered.
    std::fs::write(&gone, b"{}").unwrap();
    let res = h1(&proxy, &get(&origin, "/config.json", "")).await;
    assert_eq!((res.status, res.header("content-type").as_deref(), res.body.as_slice()), (200, Some("application/json"), &b"{}"[..]));
}

#[tokio::test(flavor = "multi_thread")]
async fn map_remote_sends_the_request_to_the_other_site_with_its_host_header() {
    let (first, other) = (origin_raw_h1(), origin_raw_h1());
    other.respond_with(&b"HTTP/1.1 200 OK\r\nX-Site: other\r\nContent-Length: 5\r\n\r\nother"[..]);
    let rules = json!({"version": 1, "map_remote": [
        {"match": {"host": "127.0.0.1", "port": first.addr.port(), "path": "/api/*"}, "to": format!("http://{}/v2", other.authority())},
        {"match": {"host": "127.0.0.1", "port": first.addr.port(), "path": "/same/*"}, "to": format!("http://{}", other.authority())}]});
    let proxy = proxy_with(rules, |_| {}).await;

    let lines = format!("X-First: 1\r\nOrigin: http://{0}\r\nReferer: http://{0}/page\r\nCookie: k=v\r\n", first.authority());
    let res = h1(&proxy, &get(&first, "/api/items?x=1&y=%20", &lines)).await;
    assert_eq!((res.status, res.header("x-site").as_deref(), res.body.as_slice()), (200, Some("other"), &b"other"[..]));
    // The other site: the target's path in place of the pattern's fixed part, the query
    // kept, `Host` the target's — and every other line as the client sent it, where it
    // stood: `Origin` and `Referer` still name the site the client asked.
    let seen = other.seen();
    assert_eq!(
        String::from_utf8_lossy(&seen[0].head),
        format!("GET /v2/items?x=1&y=%20 HTTP/1.1\r\nHost: {}\r\n{lines}\r\n", other.authority())
    );
    // A target without a path: the request's path stays.
    let post = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\nhello", first.url("/same/a/b"), first.authority());
    assert_eq!(h1(&proxy, &post).await.status, 200);
    let seen = other.seen();
    assert_eq!((String::from_utf8_lossy(&seen[1].head).into_owned(), seen[1].body.as_slice()), (format!("POST /same/a/b HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\n", other.authority()), &b"hello"[..]));
    // What the rule is not for goes where it was addressed.
    assert_eq!(h1(&proxy, &get(&first, "/web", "")).await.body, b"ok");
    assert_eq!(first.seen().iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/web"]);

    proxy.entries(3).await;
    assert_eq!((proxy.reader().raw(1).unwrap().rules, proxy.reader().raw(2).unwrap().rules, proxy.reader().raw(3).unwrap().rules), (strings(&["map_remote#0"]), strings(&["map_remote#1"]), Vec::new()));
}

#[tokio::test(flavor = "multi_thread")]
async fn map_remote_keep_host_keeps_the_original_host_header() {
    let (first, other) = (origin_raw_h1(), origin_raw_h1());
    let (tls_first, tls_other) = (origin_tls(&["h2", "http/1.1"]), origin_tls(&["h2", "http/1.1"]));
    let rules = json!({"version": 1, "map_remote": [
        {"match": {"port": first.addr.port()}, "to": format!("http://{}", other.authority()), "keep_host": true},
        {"match": {"port": tls_first.addr.port(), "path": "/kept/*"}, "to": format!("https://{}", tls_other.authority()), "keep_host": true},
        {"match": {"port": tls_first.addr.port()}, "to": format!("https://{}", tls_other.authority())}]});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(format!("{}{}", tls_first.root_pem, tls_other.root_pem))).await;

    assert_eq!(h1(&proxy, &get(&first, "/x", "X-A: 1\r\n")).await.status, 200);
    assert_eq!(String::from_utf8_lossy(&other.seen()[0].head), format!("GET /x HTTP/1.1\r\nHost: {}\r\nX-A: 1\r\n\r\n", first.authority()));
    assert!(first.seen().is_empty());

    // HTTP/2: `:authority` is what `Host` is to HTTP/1. The record says what was asked for
    // of the upstream client, and the site what arrived.
    let send = h2_connection(&proxy, &tls_first).await;
    assert_eq!(h2_get(&send, &tls_first, "/kept/1", &[("x-a", "1")]).await.unwrap().0, 200);
    assert_eq!(h2_get(&send, &tls_first, "/moved/1", &[("x-a", "1")]).await.unwrap().0, 200);
    assert!(tls_first.seen().is_empty());
    let seen = tls_other.seen();
    assert_eq!(seen.iter().map(|s| (s.version.as_str(), s.target.as_str())).collect::<Vec<_>>(), [("HTTP/2.0", "/kept/1"), ("HTTP/2.0", "/moved/1")]);
    proxy.entries(3).await;
    let authority = |seq: u64| {
        let raw = proxy.reader().raw(seq).unwrap();
        let sent = raw.sent.expect("the request that left differs");
        (sent.url, sent.headers.iter().find(|h| h.name == ":authority").map(|h| String::from_utf8_lossy(&h.value).into_owned()))
    };
    assert_eq!(authority(3), (tls_other.url("/moved/1"), Some(tls_other.authority())));
    assert_eq!(authority(2).0, tls_other.url("/kept/1"));
    // Over HTTP/2 the upstream client makes `:authority` from the URL: a host that is
    // kept is sent as a `host` line beside it, and the record says so.
    assert_eq!(seen[0].header("host"), Some(tls_first.authority().as_bytes()), "{:?}", seen[0].headers);
    assert_eq!(seen[1].header("host"), None, "{:?}", seen[1].headers);
    assert!(notes(&proxy, 2).iter().any(|note| note.contains("keep_host") && note.contains(":authority")), "{:?}", notes(&proxy, 2));
}

#[tokio::test(flavor = "multi_thread")]
async fn map_remote_to_https_from_an_http_request_and_back() {
    let plain = origin_raw_h1();
    let (tls, tls_asked) = (origin_tls(&["http/1.1"]), origin_tls(&["h2", "http/1.1"]));
    let rules = json!({"version": 1, "map_remote": [
        // What is asked of the plain site over http goes to the TLS site, and the other way round.
        {"match": {"scheme": "http", "port": plain.addr.port(), "path": "/up/*"}, "to": format!("https://{}/secure", tls.authority())},
        {"match": {"scheme": "https", "port": tls_asked.addr.port()}, "to": format!("http://{}/plain", plain.authority())}]});
    let proxy = proxy_with(rules, |cfg| cfg.upstream.extra_roots_pem = Some(format!("{}{}", tls.root_pem, tls_asked.root_pem))).await;

    // http → https: the proxy speaks TLS to the target; the client never did.
    assert_eq!(h1(&proxy, &get(&plain, "/up/a?b=1", "X-A: 1\r\n")).await.status, 200);
    let seen = tls.seen();
    assert_eq!((seen.len(), seen[0].version.as_str(), seen[0].target.as_str()), (1, "HTTP/1.1", "/secure/a?b=1"));
    assert_eq!(seen[0].lines(), [format!("Host: {}", tls.authority()), "X-A: 1".to_string()]);
    assert!(plain.seen().is_empty());

    // https → http, from an HTTP/1 client and from an HTTP/2 client: the target is asked
    // in HTTP/1.1, which is all there is without TLS, and each client is answered in the
    // version it speaks.
    let tcp = connect_through(proxy.addr, &tls_asked.authority()).await;
    let mut client = BufReader::new(tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap());
    client.write_all(format!("GET /one HTTP/1.1\r\nHost: {}\r\nX-B: 2\r\n\r\n", tls_asked.authority()).as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut client, "GET").await.unwrap().body, b"ok");
    let send = h2_connection(&proxy, &tls_asked).await;
    let (status, _, body) = h2_get(&send, &tls_asked, "/two?q=1", &[("x-b", "2")]).await.unwrap();
    assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
    let seen = plain.seen();
    assert_eq!(String::from_utf8_lossy(&seen[0].head), format!("GET /plain/one HTTP/1.1\r\nHost: {}\r\nX-B: 2\r\n\r\n", plain.authority()));
    assert_eq!((seen[1].version.as_str(), seen[1].target.as_str(), seen[1].header("x-b")), ("HTTP/1.1", "/plain/two?q=1", Some(&b"2"[..])));
    assert_eq!(seen[1].header("host"), Some(plain.authority().as_bytes()));
    assert!(tls_asked.seen().is_empty());

    proxy.entries(3).await;
    let raw = proxy.reader().raw(3).unwrap();
    assert_eq!((raw.proto.as_str(), raw.rules.as_slice(), raw.sent.as_ref().map(|s| s.url.as_str())), ("HTTP/2.0", &strings(&["map_remote#1"])[..], Some(plain.url("/plain/two?q=1").as_str())));
    assert!(raw.notes.iter().any(|note| note.contains("HTTP/1.1") && note.contains("http://")), "{:?}", raw.notes);
    // No identity is claimed for a request that sent no ClientHello; one is for the one that did.
    assert_eq!(raw.identity, None);
    assert!(proxy.reader().raw(1).unwrap().identity.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn map_remote_keeps_the_client_identity() {
    use site::*;
    use geist_core::upstream::Identity;
    let (asked, other) = (site(&["h2", "http/1.1"]), site(&["h2", "http/1.1"]));
    let roots = format!("{}{}", asked.root_pem, other.root_pem);
    let rules = json!({"version": 1, "map_remote": [{"match": {"host": "localhost", "port": asked.port}, "to": format!("https://localhost:{}", other.port)}]});
    let proxy = proxy_with(rules, |cfg| {
        cfg.upstream.extra_roots_pem = Some(roots);
        cfg.upstream.identity = Identity::Mirror;
    })
    .await;

    let chrome = browser(&proxy, "chrome_149").build().unwrap();
    let res = chrome.get(asked.url("/x?y=1")).header("x-test", "1").send().await.unwrap();
    assert_eq!((res.status(), res.version()), (wreq::StatusCode::OK, wreq::Version::HTTP_2));
    proxy.entries(1).await;

    // The site the request was mapped to sees the client, not the proxy: the same hello
    // (JA4 and all) and the same HTTP/2 opening as the client showed the proxy.
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.identity.as_deref(), raw.rules.as_slice()), (Some("mirrored"), &strings(&["map_remote#0"])[..]), "{:?}", raw.notes);
    let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
    assert_eq!(record["identity"]["kind"], "mirrored", "{}", record["identity"]);
    let visits = other.visits();
    assert_eq!(visits.len(), 1, "{visits:#?}");
    assert_same_client(&record, &visits[0]);
    let client = recorded_hello(&record);
    assert_eq!(visits[0].hello.ja4().ja4, client.ja4().ja4, "the other site saw another JA4 than the client's");
    assert_eq!(visits[0].h2.as_ref().unwrap().akamai(), "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p");
    // The site that was asked for got no request at all.
    assert_eq!((asked.requests(), asked.visits().len()), (0, 0));
    assert_eq!(raw.sent.as_ref().map(|s| s.url.clone()), Some(other.url("/x?y=1")));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_record_shows_both_urls() {
    let (first, other) = (origin_raw_h1(), origin_raw_h1());
    let rules = json!({"version": 1, "map_remote": [{"match": {"port": first.addr.port(), "path": "/api/*"}, "to": format!("http://{}/v2", other.authority())}], "block_cookies": {"on": true}});
    let proxy = proxy_with(rules, |cfg| cfg.api = Some("127.0.0.1:0".parse().unwrap())).await;
    assert_eq!(h1(&proxy, &get(&first, "/api/items?x=1", "Cookie: k=v\r\nAccept: */*\r\n")).await.status, 200);
    proxy.entries(1).await;
    let (asked, sent_to) = (first.url("/api/items?x=1"), other.url("/v2/items?x=1"));

    // The exchange is the client's: its URL and host are the ones it asked for.
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.url.as_str(), raw.host.as_str(), raw.rules.as_slice()), (asked.as_str(), "127.0.0.1", &strings(&["map_remote#0", "block_cookies"])[..]));
    let pairs = |headers: &[geist_core::http1::Header]| headers.iter().map(|h| format!("{}: {}", h.name, String::from_utf8_lossy(&h.value))).collect::<Vec<_>>();
    assert_eq!(pairs(&raw.req_headers), [format!("Host: {}", first.authority()), "Cookie: k=v".into(), "Accept: */*".into()]);
    // Beside it, where it went and as what.
    let sent = raw.sent.as_ref().expect("the request that left differs");
    assert_eq!((sent.method.as_str(), sent.url.as_str()), ("GET", sent_to.as_str()));
    assert_eq!(pairs(&sent.headers), [format!("Host: {}", other.authority()), "Accept: */*".into()]);
    assert_eq!(raw.remote_addr.as_deref(), Some(other.authority().as_str()), "where the request really went");
    assert!(raw.notes.iter().any(|note| note.contains("map_remote#0") && note.contains(&sent_to)), "{:?}", raw.notes);

    let text = proxy.reader().detail(1).unwrap();
    let at = |what: &str| text.find(what).unwrap_or_else(|| panic!("{what:?} is not in:\n{text}"));
    assert!(at(&format!("\nGET {asked}\n")) < at("\n>>> REQUEST AS SENT (") && at("\n>>> REQUEST AS SENT (") < at(&format!("\nGET {sent_to}\n")), "{text}");
    assert!(at("\nrules: map_remote#0, block_cookies\n") < at("\n>>> REQUEST ("));
    let index = index_text(&proxy);
    let line = index.lines().find(|l| l.contains("\"kind\":\"http\"")).unwrap();
    assert!(line.contains(&format!("\"url\":\"{asked}\"")) && line.contains("\"rules\":[\"map_remote#0\",\"block_cookies\"]"), "{line}");
    let api = proxy.running().api_addr().unwrap();
    let res = raw_exchange(api, "GET", format!("GET /sessions/active/entries/1?bodies=0 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", api.port()).as_bytes()).await;
    let entry: Value = serde_json::from_slice(&res.body).unwrap();
    assert_eq!((entry["url"].as_str(), entry["sent"]["url"].as_str(), entry["remoteAddr"]["port"].as_u64()), (Some(asked.as_str()), Some(sent_to.as_str()), Some(u64::from(other.addr.port()))), "{entry}");
}

// ---------------------------------------------------------------------------------------
// Rewrite (stage 4, task 3)
// ---------------------------------------------------------------------------------------

/// A rule file with one rewrite rule, for every request, of these steps.
fn rewrite(steps: Value) -> Value {
    json!({"version": 1, "rewrite": [{"match": {}, "steps": steps}]})
}

fn gzip(text: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

fn brotli(text: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    brotli::CompressorWriter::new(&mut out, 4096, 5, 20).write_all(text).unwrap();
    out
}

/// `body` as an HTTP/1 chunked body in pieces of `size`, ending with `trailers`.
fn chunked(body: &[u8], size: usize, trailers: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in body.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("0\r\n{trailers}\r\n").as_bytes());
    out
}

/// An HTTP/1 response of these header lines and this body (already framed as they say).
fn response_of(lines: &[&str], body: &[u8]) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\n".to_vec();
    for line in lines {
        out.extend_from_slice(format!("{line}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// What an HTTP/2 site of the tests answers: status, header lines, body, trailers.
type H2Reply = (u16, Vec<(&'static str, String)>, Vec<u8>, Vec<(&'static str, &'static str)>);

/// One request as [`H2Site`] received it: path, header lines, body.
type H2Seen = (String, Vec<(String, String)>, Vec<u8>);

/// An HTTP/2 site behind TLS whose answer the test decides, by path and request body.
struct H2Site {
    addr: std::net::SocketAddr,
    root_pem: String,
    seen: std::sync::Arc<std::sync::Mutex<Vec<H2Seen>>>,
}

impl H2Site {
    fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.addr.port())
    }

    fn authority(&self) -> String {
        self.addr.to_string()
    }

    fn seen(&self) -> Vec<H2Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn h2_site(reply: impl Fn(&str, &[u8]) -> H2Reply + Send + Sync + 'static) -> H2Site {
    let (config, root_pem) = test_server_config(&["h2"]);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
    let seen: std::sync::Arc<std::sync::Mutex<Vec<H2Seen>>> = std::sync::Arc::default();
    let (reply, all) = (std::sync::Arc::new(reply), seen.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, reply, all) = (acceptor.clone(), reply.clone(), all.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    let (reply, all) = (reply.clone(), all.clone());
                    tokio::spawn(async move {
                        let (parts, mut recv) = request.into_parts();
                        let mut body = Vec::new();
                        while let Some(chunk) = recv.data().await {
                            // A body that is not as long as its content-length says ends here.
                            let Ok(chunk) = chunk else { return };
                            let _ = recv.flow_control().release_capacity(chunk.len());
                            body.extend_from_slice(&chunk);
                        }
                        let path = parts.uri.path_and_query().map(|p| p.to_string()).unwrap_or_default();
                        let lines = parts.headers.iter().map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
                        all.lock().unwrap().push((path.clone(), lines, body.clone()));
                        let (status, lines, mut answer, trailers) = reply(&path, &body);
                        let mut response = http::Response::builder().status(status);
                        for (name, value) in lines {
                            response = response.header(name, value);
                        }
                        let Ok(mut send) = respond.send_response(response.body(()).unwrap(), false) else { return };
                        let mut answer = Bytes::from(std::mem::take(&mut answer));
                        while !answer.is_empty() {
                            send.reserve_capacity(answer.len());
                            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                                Some(Ok(n)) if n > 0 => {
                                    if send.send_data(answer.split_to(n.min(answer.len())), false).is_err() {
                                        return;
                                    }
                                }
                                Some(Ok(_)) => {}
                                _ => return,
                            }
                        }
                        if trailers.is_empty() {
                            let _ = send.send_data(Bytes::new(), true);
                        } else {
                            let mut map = http::HeaderMap::new();
                            for (name, value) in trailers {
                                map.insert(name, http::HeaderValue::from_static(value));
                            }
                            let _ = send.send_trailers(map);
                        }
                    });
                }
            });
        }
    });
    H2Site { addr, root_pem, seen }
}

/// An HTTP/2 connection through the proxy to the site at `authority`, made by hand.
async fn h2_to(proxy: &TestProxy, authority: &str) -> h2::client::SendRequest<Bytes> {
    let tcp = connect_through(proxy.addr, authority).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    send
}

/// A response over HTTP/2 with what ended it: status, headers, body, trailers.
type H2Full = (u16, Vec<(String, String)>, Vec<u8>, Vec<(String, String)>);

/// One request over HTTP/2 as the `h2` crate's client sends and reads it: a response that
/// is not well-formed (a `content-length` that is not the length of its DATA) is an error.
async fn h2_send(send: &h2::client::SendRequest<Bytes>, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Result<H2Full, h2::Error> {
    let mut request = http::Request::builder().method(method).uri(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut send = send.clone().ready().await?;
    let (response, mut stream) = send.send_request(request.body(()).unwrap(), body.is_none())?;
    if let Some(body) = body {
        let mut left = Bytes::copy_from_slice(body);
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
    let response = tokio::time::timeout(Duration::from_secs(30), response).await.expect("no answer over HTTP/2 in 30 s")?;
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

fn file(proxy: &TestProxy, name: &str) -> Option<Vec<u8>> {
    std::fs::read(proxy.session_dir().join(name)).ok()
}

fn lines_of(headers: &[geist_core::http1::Header]) -> Vec<String> {
    headers.iter().map(|h| format!("{}: {}", h.name, String::from_utf8_lossy(&h.value))).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_header_rewrite_reaches_the_site_in_place() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let steps = json!([
        {"where": "request", "what": "header", "op": "set", "name": "user-agent", "value": "rewritten/1.0"},
        {"where": "request", "what": "header", "op": "add", "name": "X-Added", "value": "yes"},
        {"where": "request", "what": "header", "op": "remove", "name": "x-drop"},
        {"where": "request", "what": "header", "op": "replace", "name": "Accept-Language", "find": "en", "value": "de"},
    ]);
    let proxy = proxy_with(rewrite(steps), |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let auth = origin.authority();

    // HTTP/1: the lines the rule names are changed where they stand; the others keep
    // their place and their spelling, and the new line comes last.
    let res = h1(&proxy, &get(&origin, "/h1", "X-First: 1\r\nUser-Agent: curl/8\r\naccept-language: en-GB, en\r\nX-Drop: a\r\nX-MiXeD-case: Kept\r\nuser-agent: second\r\nx-drop: b\r\nX-Last: 9\r\n")).await;
    assert_eq!(res.status, 200);
    assert_eq!(
        origin.seen()[0].lines(),
        [format!("Host: {auth}"), "X-First: 1".into(), "User-Agent: rewritten/1.0".into(), "accept-language: de-GB, de".into(), "X-MiXeD-case: Kept".into(), "X-Last: 9".into(), "X-Added: yes".into()]
    );
    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.rules, ["rewrite#0"]);
    assert_eq!(lines_of(&raw.req_headers)[2..4], ["User-Agent: curl/8".to_string(), "accept-language: en-GB, en".to_string()], "the record keeps what the client sent");
    assert_eq!(lines_of(&raw.sent.as_ref().expect("what left differs").headers), origin.seen()[0].lines(), "what the record says left is what the site received");
    assert_eq!(raw.delivered, None, "nothing of the response was changed");

    // HTTP/2: the same, in the order the site's HTTP/2 library hands the fields over.
    let send = h2_connection(&proxy, &tls).await;
    let (status, _, _) = h2_get(&send, &tls, "/h2", &[("x-first", "1"), ("user-agent", "curl/8"), ("accept-language", "en"), ("x-drop", "a"), ("x-last", "9")]).await.unwrap();
    assert_eq!(status, 200);
    let seen = &tls.seen()[0];
    let got: Vec<String> = seen.headers.iter().map(|(n, v)| format!("{n}: {}", String::from_utf8_lossy(v))).collect();
    assert_eq!(got, ["x-first: 1", "user-agent: rewritten/1.0", "accept-language: de", "x-last: 9", "x-added: yes"]);
    proxy.entries(2).await;
    let raw = proxy.reader().raw(2).unwrap();
    let sent = lines_of(&raw.sent.as_ref().unwrap().headers);
    assert_eq!(sent[..4], [":method: GET".to_string(), ":scheme: https".to_string(), format!(":authority: {}", tls.authority()), ":path: /h2".to_string()], "the pseudo-headers are not a header step's to touch");
    assert_eq!(sent[4..], ["x-first: 1", "user-agent: rewritten/1.0", "accept-language: de", "x-last: 9", "X-Added: yes"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_url_rewrite_changes_the_request_line_and_pseudo_headers() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let steps = json!([
        {"where": "request", "what": "url", "op": "replace", "find": "/v1/(\\w+)", "regex": true, "value": "/v2/$1.json"},
        {"where": "request", "what": "query", "op": "set", "name": "debug", "value": "1"},
        {"where": "request", "what": "query", "op": "remove", "name": "token"},
    ]);
    let proxy = proxy_with(rewrite(steps), |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;

    // HTTP/1: the request line the site reads is the rewritten one; the Host line stays.
    let res = h1(&proxy, &get(&origin, "/v1/items?token=secret&page=2", "Accept: */*\r\n")).await;
    assert_eq!(res.status, 200);
    let seen = &origin.seen()[0];
    assert_eq!(seen.target, "/v2/items.json?page=2&debug=1");
    assert_eq!(seen.lines(), [format!("Host: {}", origin.authority()), "Accept: */*".into()]);
    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.url.as_str(), raw.rules.as_slice()), (origin.url("/v1/items?token=secret&page=2").as_str(), &strings(&["rewrite#0"])[..]));
    let sent = raw.sent.as_ref().expect("the URL that left differs");
    assert_eq!(sent.url, origin.url("/v2/items.json?page=2&debug=1"));
    assert_eq!(sent.headers, raw.req_headers, "no header line was touched");
    let text = proxy.reader().detail(1).unwrap();
    assert!(text.contains(&format!("\nGET {}\n", origin.url("/v1/items?token=secret&page=2"))) && text.contains(&format!("\nGET {}\n", origin.url("/v2/items.json?page=2&debug=1"))), "{text}");

    // HTTP/2: `:path` as the site reads it, and as the record says it left.
    let send = h2_connection(&proxy, &tls).await;
    let (status, _, _) = h2_get(&send, &tls, "/v1/users?token=t", &[]).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(tls.seen()[0].target, "/v2/users.json?debug=1");
    proxy.entries(2).await;
    let raw = proxy.reader().raw(2).unwrap();
    let sent = raw.sent.as_ref().unwrap();
    assert_eq!(sent.url, tls.url("/v2/users.json?debug=1"));
    assert!(lines_of(&sent.headers).contains(&":path: /v2/users.json?debug=1".to_string()) && lines_of(&raw.req_headers).contains(&":path: /v1/users?token=t".to_string()), "{:?}", sent.headers);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_status_rewrite_reaches_the_client() {
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let steps = json!([
        {"where": "response", "what": "status", "op": "set", "value": "503"},
        {"where": "response", "what": "header", "op": "set", "name": "Retry-After", "value": "1"},
    ]);
    let proxy = proxy_with(rewrite(steps), |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;

    let res = h1(&proxy, &get(&origin, "/h1", "")).await;
    assert_eq!((res.status, res.body.as_slice(), res.header("retry-after").as_deref()), (503, &b"ok"[..], Some("1")));
    assert!(res.head.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "{}", res.head);
    let send = h2_connection(&proxy, &tls).await;
    let (status, headers, body) = h2_get(&send, &tls, "/h2", &[]).await.unwrap();
    assert_eq!((status, body.as_slice(), value_of(&headers, "retry-after")), (503, &b"ok"[..], Some("1")));

    proxy.entries(2).await;
    for seq in [1, 2] {
        let raw = proxy.reader().raw(seq).unwrap();
        assert_eq!((raw.status, raw.rules.as_slice(), raw.sent.as_ref()), (200, &strings(&["rewrite#0"])[..], None), "{seq}");
        let delivered = raw.delivered.as_ref().expect("the status delivered differs");
        assert_eq!(delivered.status, 503);
        assert!(lines_of(&delivered.headers).contains(&"Retry-After: 1".to_string()), "{:?}", delivered.headers);
        let text = proxy.reader().detail(seq).unwrap();
        assert!(text.contains("\n<<< RESPONSE (") && text.contains("\n<<< RESPONSE AS DELIVERED (") && text.contains("\n503\n"), "{text}");
    }
    let index = index_text(&proxy);
    assert!(index.lines().filter(|l| l.contains("\"kind\":\"http\"")).all(|l| l.contains("\"status\":200,") && l.contains("\"rules\":[\"rewrite#0\"]")), "{index}");
}

/// The review focus of the task: whatever the framing of the message a body step changes
/// — a length, chunks, HTTP/2 frames, with or without a content coding, request or
/// response — what leaves is a well-formed message with the changed text in it, as the
/// one that reads it sees it: a real client for responses, a real server for requests.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_rewrite_keeps_the_message_well_formed_for_every_framing() {
    const SITE_TEXT: &[u8] = b"<p>the cat sat on the mat; the cat slept</p>";
    const CLIENT_GETS: &[u8] = b"<p>the elephant sat on the mat; the elephant slept</p>";
    const CLIENT_TEXT: &[u8] = b"{\"colour\": \"red\", \"n\": 1}";
    const SITE_GETS: &[u8] = b"{\"colour\": \"ultraviolet\", \"n\": 1}";
    let steps = json!([
        {"where": "response", "what": "body", "op": "replace", "find": "cat", "value": "elephant"},
        {"where": "request", "what": "body", "op": "replace", "find": "\"(colour)\": \"\\w+\"", "regex": true, "value": "\"$1\": \"ultraviolet\""},
    ]);
    let origin = origin_raw_h1();
    let site = h2_site(|path, _| {
        let length = |body: &[u8]| ("content-length", body.len().to_string());
        match path {
            "/plain" => (200, vec![("content-type", "text/html".to_string())], SITE_TEXT.to_vec(), vec![]),
            "/length" => (200, vec![("content-type", "text/html".to_string()), length(SITE_TEXT)], SITE_TEXT.to_vec(), vec![]),
            "/gzip" => (200, vec![("content-encoding", "gzip".to_string()), length(&gzip(SITE_TEXT)), ("vary", "accept-encoding".to_string())], gzip(SITE_TEXT), vec![]),
            "/br" => (200, vec![("content-encoding", "br".to_string())], brotli(SITE_TEXT), vec![]),
            "/trailers" => (200, vec![("content-type", "application/grpc".to_string())], SITE_TEXT.to_vec(), vec![("grpc-status", "0")]),
            _ => (200, vec![], b"ok".to_vec(), vec![]),
        }
    });
    let proxy = proxy_with(rewrite(steps), |cfg| cfg.upstream.extra_roots_pem = Some(site.root_pem.clone())).await;
    let plain = proxied_client(&format!("http://{}", proxy.addr), &proxy.ca_pem(), false);
    let mut seq = 0;

    // --- Responses over HTTP/1: a length, chunks, gzip with a length, brotli in chunks.
    let gz = gzip(SITE_TEXT);
    let br = brotli(SITE_TEXT);
    let framings: Vec<(&str, Vec<u8>, bool)> = vec![
        ("content-length", response_of(&["Content-Type: text/html", &format!("Content-Length: {}", SITE_TEXT.len()), "X-After: 1"], SITE_TEXT), false),
        ("chunked", response_of(&["Content-Type: text/html", "Transfer-Encoding: chunked", "X-After: 1"], &chunked(SITE_TEXT, 7, "")), false),
        ("gzip", response_of(&["Content-Encoding: gzip", &format!("Content-Length: {}", gz.len()), "X-After: 1"], &gz), true),
        ("brotli, chunked", response_of(&["Content-Encoding: br", "Transfer-Encoding: chunked", "X-After: 1"], &chunked(&br, 5, "")), true),
    ];
    for (what, response, coded) in &framings {
        origin.respond_with(response.clone());
        // A real client reads it: the status, the headers, a body of the length they say.
        let res = plain.get(origin.url("/page")).send().await.unwrap_or_else(|e| panic!("{what}: {e:?}"));
        seq += 1;
        assert_eq!(res.status().as_u16(), 200, "{what}");
        let header = |name: &str| res.headers().get(name).map(|v| v.to_str().unwrap().to_string());
        assert_eq!(header("content-length"), Some(CLIENT_GETS.len().to_string()), "{what}");
        assert_eq!((header("transfer-encoding"), header("content-encoding"), header("x-after").as_deref()), (None, None, Some("1")), "{what}");
        assert_eq!(res.bytes().await.unwrap_or_else(|e| panic!("{what}: {e:?}")), CLIENT_GETS, "{what}");
        // And two in a row on one connection: the first message ends where it says it does.
        let mut io = proxy.connect().await;
        for _ in 0..2 {
            io.write_all(get(&origin, "/page", "").as_bytes()).await.unwrap();
            let res = tokio::time::timeout(Duration::from_secs(20), read_response(&mut io, "GET")).await.unwrap_or_else(|_| panic!("{what}: no second response")).unwrap();
            seq += 1;
            assert_eq!((res.status, res.body.as_slice()), (200, CLIENT_GETS), "{what}");
        }
        // The record: the site's bytes as they came, the changed body beside them.
        proxy.entries(seq).await;
        let raw = proxy.reader().raw(seq as u64).unwrap();
        assert_eq!(raw.rules, ["rewrite#0"], "{what}");
        let site_body = file(&proxy, &format!("raw/{seq:06}.res")).unwrap();
        assert_eq!(site_body, match *what { "gzip" => gz.clone(), "brotli, chunked" => br.clone(), _ => SITE_TEXT.to_vec() }, "{what}");
        assert_eq!(file(&proxy, &format!("raw/{seq:06}.res.delivered.bin")).as_deref(), Some(CLIENT_GETS), "{what}");
        let delivered = lines_of(&raw.delivered.as_ref().expect("the head delivered differs").headers);
        assert!(delivered.contains(&format!("content-length: {}", CLIENT_GETS.len())) && !delivered.iter().any(|l| l.starts_with("content-encoding") || l.starts_with("transfer-encoding")), "{what}: {delivered:?}");
        assert_eq!(raw.notes.iter().any(|note| note.contains("rewrite#0") && note.contains("content-encoding") && note.contains("not compressed again")), *coded, "{what}: {:?}", raw.notes);
        let text = proxy.reader().detail(seq as u64).unwrap();
        assert!(text.contains("\n<<< RESPONSE AS DELIVERED (") && text.contains("the elephant slept") && text.contains("the cat slept"), "{what}:\n{text}");
    }

    // --- Responses over HTTP/2, read by the `h2` crate's client: DATA frames of the new
    // body, a content-length that is true of them where there was one, trailers after them.
    let send = h2_to(&proxy, &site.authority()).await;
    for (path, had_length, coded, trailers) in [("/plain", false, false, false), ("/length", true, false, false), ("/gzip", true, true, false), ("/br", false, true, false), ("/trailers", false, false, true)] {
        let (status, headers, body, ended_with) = h2_send(&send, "GET", &site.url(path), &[], None).await.unwrap_or_else(|e| panic!("{path}: {e}"));
        seq += 1;
        assert_eq!((status, body.as_slice()), (200, CLIENT_GETS), "{path}");
        assert_eq!(value_of(&headers, "content-length").map(str::to_string), had_length.then(|| CLIENT_GETS.len().to_string()), "{path}: {headers:?}");
        assert_eq!(value_of(&headers, "content-encoding"), None, "{path}");
        assert_eq!(ended_with, if trailers { vec![("grpc-status".to_string(), "0".to_string())] } else { vec![] }, "{path}");
        proxy.entries(seq).await;
        let raw = proxy.reader().raw(seq as u64).unwrap();
        assert_eq!((raw.rules.as_slice(), raw.proto.as_str()), (&strings(&["rewrite#0"])[..], "HTTP/2.0"), "{path}");
        assert_eq!(file(&proxy, &format!("raw/{seq:06}.res.delivered.bin")).as_deref(), Some(CLIENT_GETS), "{path}");
        assert_eq!(raw.notes.iter().any(|note| note.contains("not compressed again")), coded, "{path}: {:?}", raw.notes);
        assert_eq!(lines_of(&raw.res_trailers), if trailers { vec!["grpc-status: 0".to_string()] } else { vec![] }, "{path}");
    }
    // A whole real client over HTTP/2 as well.
    let h2_client = proxied_client(&format!("http://{}", proxy.addr), &proxy.ca_pem(), true);
    let res = h2_client.get(site.url("/gzip")).send().await.unwrap();
    seq += 1;
    assert_eq!((res.status().as_u16(), res.headers().get("content-length").map(|v| v.to_str().unwrap().to_string())), (200, Some(CLIENT_GETS.len().to_string())));
    assert_eq!(res.bytes().await.unwrap(), CLIENT_GETS);

    // An HTTP/1 response that ends with trailers keeps them: it stays chunked.
    origin.respond_with(response_of(&["Transfer-Encoding: chunked", "Trailer: X-Sum"], &chunked(SITE_TEXT, 9, "X-Sum: abc\r\n")));
    let bytes = raw_bytes(&proxy, format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.url("/t"), origin.authority()).as_bytes()).await;
    seq += 1;
    let text = String::from_utf8_lossy(&bytes);
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked") && !head.to_ascii_lowercase().contains("content-length"), "{head}");
    assert_eq!(body, format!("{:x}\r\n{}\r\n0\r\nx-sum: abc\r\n\r\n", CLIENT_GETS.len(), String::from_utf8_lossy(CLIENT_GETS)), "{text}");

    // --- Requests over HTTP/1, read by a server that takes the framing at its word.
    origin.respond_with(OK_RESPONSE);
    let gz = gzip(CLIENT_TEXT);
    let br = brotli(CLIENT_TEXT);
    let stream = |body: Vec<u8>| wreq::Body::wrap_stream(futures_util::stream::iter(body.chunks(6).map(|piece| Ok::<_, std::io::Error>(Bytes::copy_from_slice(piece))).collect::<Vec<_>>()));
    let requests: Vec<(&str, wreq::RequestBuilder, Vec<u8>, bool)> = vec![
        ("content-length", plain.post(origin.url("/up")).header("Content-Type", "application/json").body(CLIENT_TEXT.to_vec()), CLIENT_TEXT.to_vec(), false),
        ("chunked", plain.post(origin.url("/up")).header("Content-Type", "application/json").body(stream(CLIENT_TEXT.to_vec())), CLIENT_TEXT.to_vec(), false),
        ("gzip", plain.post(origin.url("/up")).header("Content-Encoding", "gzip").body(gz.clone()), gz.clone(), true),
        ("brotli, chunked", plain.post(origin.url("/up")).header("Content-Encoding", "br").body(stream(br.clone())), br.clone(), true),
    ];
    for (what, request, as_sent, coded) in requests {
        let before = origin.seen().len();
        let res = request.send().await.unwrap_or_else(|e| panic!("{what}: {e:?}"));
        seq += 1;
        assert_eq!((res.status().as_u16(), res.bytes().await.unwrap().as_ref()), (200, &b"ok"[..]), "{what}");
        let seen = &origin.seen()[before];
        assert_eq!(String::from_utf8_lossy(&seen.body), String::from_utf8_lossy(SITE_GETS), "{what}");
        assert_eq!(seen.header("content-length"), Some(SITE_GETS.len().to_string().as_bytes()), "{what}: {:?}", seen.lines());
        assert_eq!((seen.header("transfer-encoding"), seen.header("content-encoding")), (None, None), "{what}: {:?}", seen.lines());
        proxy.entries(seq).await;
        let raw = proxy.reader().raw(seq as u64).unwrap();
        assert_eq!(raw.rules, ["rewrite#0"], "{what}");
        assert_eq!(file(&proxy, &format!("raw/{seq:06}.req")), Some(as_sent), "{what}: the record keeps the client's bytes");
        assert_eq!(file(&proxy, &format!("raw/{seq:06}.req.sent.bin")).as_deref(), Some(SITE_GETS), "{what}");
        assert_eq!(lines_of(&raw.sent.as_ref().expect("the head that left differs").headers), seen.lines(), "{what}: the record says what the site received");
        assert_eq!(raw.notes.iter().any(|note| note.contains("rewrite#0") && note.contains("not compressed again")), coded, "{what}: {:?}", raw.notes);
        let text = proxy.reader().detail(seq as u64).unwrap();
        assert!(text.contains("\n>>> REQUEST AS SENT (") && text.contains("ultraviolet"), "{what}:\n{text}");
    }

    // --- Requests over HTTP/2, read by the `h2` crate's server: it ends a stream whose
    // DATA is not as long as its content-length says, and records nothing of it.
    for (what, headers, body, had_length) in [
        ("frames", vec![("content-type", "application/json".to_string())], CLIENT_TEXT.to_vec(), false),
        ("content-length", vec![("content-length", CLIENT_TEXT.len().to_string())], CLIENT_TEXT.to_vec(), true),
        ("gzip", vec![("content-encoding", "gzip".to_string()), ("content-length", gz.len().to_string())], gz.clone(), true),
        ("brotli", vec![("content-encoding", "br".to_string())], br.clone(), false),
    ] {
        let before = site.seen().len();
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let (status, _, answer, _) = h2_send(&send, "POST", &site.url("/up"), &headers, Some(&body)).await.unwrap_or_else(|e| panic!("{what}: {e}"));
        seq += 1;
        assert_eq!((status, answer.as_slice()), (200, &b"ok"[..]), "{what}");
        let (_, lines, got) = site.seen().get(before).cloned().unwrap_or_else(|| panic!("{what}: the site took no such request"));
        assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(SITE_GETS), "{what}");
        assert_eq!(value_of(&lines, "content-length").map(str::to_string), had_length.then(|| SITE_GETS.len().to_string()), "{what}: {lines:?}");
        assert_eq!(value_of(&lines, "content-encoding"), None, "{what}");
        proxy.entries(seq).await;
        assert_eq!(file(&proxy, &format!("raw/{seq:06}.req.sent.bin")).as_deref(), Some(SITE_GETS), "{what}");
        assert_eq!(file(&proxy, &format!("raw/{seq:06}.req")), Some(body), "{what}");
    }

    // A body the steps leave as it was is not touched at all: its coding and framing stay.
    origin.respond_with(response_of(&["Content-Encoding: gzip", "Transfer-Encoding: chunked"], &chunked(&gzip(b"no such animal here"), 8, "")));
    let res = h1(&proxy, &get(&origin, "/same", "")).await;
    seq += 1;
    assert_eq!((res.header("content-encoding").as_deref(), res.header("transfer-encoding").as_deref(), res.body), (Some("gzip"), Some("chunked"), gzip(b"no such animal here")));
    proxy.entries(seq).await;
    let raw = proxy.reader().raw(seq as u64).unwrap();
    assert!(raw.rules.is_empty() && raw.delivered.is_none() && file(&proxy, &format!("raw/{seq:06}.res.delivered.bin")).is_none(), "{raw:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_over_the_cap_streams_through_untouched_with_a_note() {
    use geist_core::rules::body::EDIT_CAP;
    let steps = json!([
        {"where": "response", "what": "body", "op": "set", "value": "replaced"},
        {"where": "request", "what": "body", "op": "set", "value": "replaced"},
    ]);
    let origin = origin_raw_h1();
    let tls = origin_tls(&["h2"]);
    let proxy = proxy_with(rewrite(steps), |cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let big = noise(EDIT_CAP + 70_000);
    let untouched = |seq: u64, side: &str| {
        let raw = proxy.reader().raw(seq).unwrap();
        assert!(
            raw.notes.iter().any(|note| note.contains("rewrite#0") && note.contains(side) && note.contains("larger than") && note.contains("not applied")),
            "{seq} {side}: {:?}",
            raw.notes
        );
        raw
    };

    // A response with a length, and one in chunks: every byte, in order, framed as it was.
    origin.respond_with(response_of(&[&format!("Content-Length: {}", big.len())], &big));
    let res = h1(&proxy, &get(&origin, "/length", "")).await;
    assert_eq!(res.header("content-length"), Some(big.len().to_string()));
    assert!(res.body == big, "the body with a length arrived changed ({} bytes)", res.body.len());
    origin.respond_with(response_of(&["Transfer-Encoding: chunked"], &chunked(&big, 60_000, "")));
    let res = h1(&proxy, &get(&origin, "/chunked", "")).await;
    assert_eq!(res.header("transfer-encoding").as_deref(), Some("chunked"));
    assert!(res.body == big, "the chunked body arrived changed ({} bytes)", res.body.len());
    proxy.entries(2).await;
    for seq in [1, 2] {
        let raw = untouched(seq, "response");
        assert!(raw.rules.is_empty() && raw.delivered.is_none() && raw.outcome == "complete", "{seq}: {:?} {:?}", raw.rules, raw.outcome);
        assert!(file(&proxy, &format!("raw/{seq:06}.res")).unwrap() == big && file(&proxy, &format!("raw/{seq:06}.res.delivered.bin")).is_none());
    }
    // A response at the cap is still changed.
    let at_cap = vec![b'x'; EDIT_CAP];
    origin.respond_with(response_of(&[&format!("Content-Length: {}", at_cap.len())], &at_cap));
    assert_eq!(h1(&proxy, &get(&origin, "/at-cap", "")).await.body, b"replaced");

    // A request: the site reads what the client sent, to the byte.
    origin.respond_with(OK_RESPONSE);
    let mut request = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n\r\n", origin.url("/up"), origin.authority(), big.len()).into_bytes();
    request.extend_from_slice(&big);
    let before = origin.seen().len();
    let res = raw_exchange(proxy.addr, "POST", &request).await;
    assert_eq!(res.body, b"replaced", "the small response is still changed");
    let seen = &origin.seen()[before];
    assert!(seen.body == big && seen.header("content-length") == Some(big.len().to_string().as_bytes()), "the site read {} bytes", seen.body.len());
    proxy.entries(4).await;
    let raw = untouched(4, "request");
    assert!(raw.sent.is_none() && file(&proxy, "raw/000004.req.sent.bin").is_none() && file(&proxy, "raw/000004.req").unwrap() == big);
    assert_eq!(raw.rules, ["rewrite#0"], "the response of the same exchange was changed");

    // HTTP/2, both ways at once: the site sends back what it got.
    let send = h2_to(&proxy, &tls.authority()).await;
    let (status, _, echoed, _) = h2_send(&send, "POST", &tls.url("/echo"), &[], Some(&big)).await.unwrap();
    assert_eq!(status, 200);
    assert!(echoed == big && tls.seen()[0].body == big, "{} bytes came back", echoed.len());
    proxy.entries(5).await;
    let raw = untouched(5, "request");
    untouched(5, "response");
    assert!(raw.rules.is_empty() && raw.sent.is_none() && raw.delivered.is_none() && raw.outcome == "complete", "{:?}", raw.rules);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_does_not_decode_is_left_alone_with_a_note() {
    let steps = json!([
        {"where": "response", "what": "body", "op": "replace", "find": "a", "value": "b"},
        {"where": "request", "what": "body", "op": "replace", "find": "a", "value": "b"},
    ]);
    let origin = origin_raw_h1();
    let proxy = proxy_with(rewrite(steps), |_| {}).await;
    let whole = gzip(b"a banana a day");
    let cases: Vec<(&str, &str, Vec<u8>, &str)> = vec![
        // Said to be gzip and is not; gzip cut short; a coding nobody here undoes; two.
        ("not gzip", "gzip", b"a banana, as it is".to_vec(), "does not decode"),
        ("cut short", "gzip", whole[..whole.len() - 6].to_vec(), "does not decode"),
        ("unknown", "compress", b"a banana".to_vec(), "cannot undo"),
        ("two", "gzip, br", gzip(b"a banana"), "cannot undo"),
    ];
    for (nth, (what, coding, body, why)) in cases.iter().enumerate() {
        let seq = nth as u64 * 2 + 1;
        // The response.
        origin.respond_with(response_of(&[&format!("Content-Encoding: {coding}"), &format!("Content-Length: {}", body.len())], body));
        let res = h1(&proxy, &get(&origin, "/down", "")).await;
        assert_eq!((res.header("content-encoding").as_deref(), res.header("content-length"), &res.body), (Some(*coding), Some(body.len().to_string()), body), "{what}");
        // The request.
        origin.respond_with(OK_RESPONSE);
        let mut request = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\n\r\n", origin.url("/up"), origin.authority(), body.len()).into_bytes();
        request.extend_from_slice(body);
        assert_eq!(raw_exchange(proxy.addr, "POST", &request).await.status, 200, "{what}");
        let seen = origin.seen().last().cloned().unwrap();
        assert_eq!((seen.header("content-encoding"), &seen.body), (Some(coding.as_bytes()), body), "{what}");
        proxy.entries(seq as usize + 1).await;
        for (seq, side) in [(seq, "response"), (seq + 1, "request")] {
            let raw = proxy.reader().raw(seq).unwrap();
            assert!(raw.notes.iter().any(|note| note.contains("rewrite#0") && note.contains(side) && note.contains(why) && note.contains("left as it was")), "{what} {side}: {:?}", raw.notes);
            assert!(raw.rules.is_empty() && raw.sent.is_none() && raw.delivered.is_none(), "{what} {side}: {:?}", raw.rules);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_without_a_body_gets_no_body_edit() {
    let steps = json!([{"where": "response", "what": "body", "op": "set", "value": "a body that must not appear"}]);
    let origin = origin_raw_h1();
    let proxy = proxy_with(rewrite(steps), |_| {}).await;
    // HEAD: the head says the length the body would have; nothing follows it.
    origin.respond_with(&b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1234\r\n\r\n"[..]);
    let mut io = proxy.connect().await;
    io.write_all(format!("HEAD {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/head"), origin.authority()).as_bytes()).await.unwrap();
    let res = read_response(&mut io, "HEAD").await.unwrap();
    assert_eq!((res.status, res.header("content-length").as_deref(), res.body.len()), (200, Some("1234"), 0));
    // 304 and 204 on the same connection: it is still in step.
    for (status, line) in [(304, "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n"), (204, "HTTP/1.1 204 No Content\r\n\r\n")] {
        origin.respond_with(line.as_bytes());
        io.write_all(get(&origin, "/bodiless", "").as_bytes()).await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(10), read_response(&mut io, "GET")).await.expect("the connection fell out of step").unwrap();
        assert_eq!((res.status, res.body.len(), res.header("content-length")), (status, 0, None));
    }
    // A response with an empty body has one: it is set.
    origin.respond_with(&b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..]);
    io.write_all(get(&origin, "/empty", "").as_bytes()).await.unwrap();
    let res = read_response(&mut io, "GET").await.unwrap();
    assert_eq!(res.body, b"a body that must not appear");
    proxy.entries(4).await;
    for seq in 1..=3 {
        let raw = proxy.reader().raw(seq).unwrap();
        assert!(raw.rules.is_empty() && raw.delivered.is_none() && file(&proxy, &format!("raw/{seq:06}.res.delivered.bin")).is_none(), "{seq}: {raw:?}");
    }
    assert_eq!(proxy.reader().raw(4).unwrap().rules, ["rewrite#0"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn expect_100_continue_still_works_when_the_request_body_is_buffered() {
    let steps = json!([{"where": "request", "what": "body", "op": "replace", "find": "draft", "value": "final version"}]);
    let origin = origin_raw_h1();
    let proxy = proxy_with(rewrite(steps), |_| {}).await;
    let mut io = proxy.connect().await;
    let body = b"this is the draft";
    io.write_all(format!("PUT {} HTTP/1.1\r\nHost: {}\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n", origin.url("/doc"), origin.authority(), body.len()).as_bytes()).await.unwrap();
    // The client waits to be told to go on, as one that honours the header does.
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), io.read_line(&mut line)).await.expect("no 100 Continue: the proxy waits for a body the client is waiting to send").unwrap();
    assert_eq!(line, "HTTP/1.1 100 Continue\r\n");
    io.read_line(&mut line).await.unwrap();
    assert!(origin.seen().is_empty(), "the site was sent something before the body was there to change");
    io.write_all(body).await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(10), read_response(&mut io, "PUT")).await.expect("no response").unwrap();
    assert_eq!(res.status, 200);
    let seen = &origin.seen()[0];
    assert_eq!((seen.body.as_slice(), seen.header("content-length")), (&b"this is the final version"[..], Some(&b"25"[..])));
    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert!(raw.notes.iter().any(|note| note.contains("100 Continue")), "{:?}", raw.notes);
    assert_eq!(raw.notes.iter().filter(|note| note.contains("100 Continue")).count(), 1, "{:?}", raw.notes);
}

/// What the proxy sends itself goes through the same steps.
#[tokio::test(flavor = "multi_thread")]
async fn a_composed_request_is_rewritten_like_a_clients() {
    use geist_core::replay::{ComposeRequest, ReplayIdentity};
    let steps = json!([
        {"where": "request", "what": "body", "op": "replace", "find": "one", "value": "three"},
        {"where": "request", "what": "header", "op": "set", "name": "X-By", "value": "rule"},
        {"where": "response", "what": "body", "op": "replace", "find": "ok", "value": "changed"},
    ]);
    let origin = origin_raw_h1();
    let proxy = proxy_with(rewrite(steps), |_| {}).await;
    let header = |n: &str, v: &str| geist_core::http1::Header::new(n, v.as_bytes());
    let request = ComposeRequest { method: "POST".into(), url: origin.url("/made"), headers: vec![header("Host", &origin.authority()), header("Content-Length", "7")], body: b"one two".to_vec(), proto: None };
    assert_eq!(proxy.running().compose(request, ReplayIdentity::Plain).await.unwrap(), 1);
    proxy.entries(1).await;
    let seen = &origin.seen()[0];
    assert_eq!((seen.body.as_slice(), seen.header("content-length"), seen.header("x-by")), (&b"three two"[..], Some(&b"9"[..]), Some(&b"rule"[..])));
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.rules.as_slice(), raw.outcome.as_str()), (&strings(&["rewrite#0"])[..], "complete"));
    assert_eq!((file(&proxy, "raw/000001.req").as_deref(), file(&proxy, "raw/000001.req.sent.bin").as_deref()), (Some(&b"one two"[..]), Some(&b"three two"[..])));
    assert_eq!((file(&proxy, "raw/000001.res").as_deref(), file(&proxy, "raw/000001.res.delivered.bin").as_deref()), (Some(&b"ok"[..]), Some(&b"changed"[..])));
    assert!(lines_of(&raw.delivered.as_ref().unwrap().headers).contains(&"content-length: 7".to_string()), "{:?}", raw.delivered);
}

/// A header step cannot change what frames a message. The reviewer's case: `content-length`
/// set to 2 on a 10-byte response had the client take the other 8 bytes for the next
/// response on its connection. Such steps are refused when the rules are set; a step that
/// names no header (a `replace` across all of them) leaves those two lines alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_header_step_cannot_change_what_frames_a_message() {
    let origin = origin_raw_h1();
    origin.respond_with(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Type: text/plain\r\n\r\n0123456789".to_vec());
    let proxy = proxy_with(json!({"version": 1}), |_| {}).await;
    for name in ["content-length", "Transfer-Encoding"] {
        for side in ["request", "response"] {
            for step in [
                json!({"where": side, "what": "header", "op": "set", "name": name, "value": "2"}),
                json!({"where": side, "what": "header", "op": "add", "name": name, "value": "2"}),
                json!({"where": side, "what": "header", "op": "remove", "name": name}),
                json!({"where": side, "what": "header", "op": "replace", "name": name, "find": "1", "value": "2"}),
            ] {
                let rules = Rules::from_json(&json!({"version": 1, "rewrite": [{"match": {}, "steps": [step.clone()]}]})).unwrap();
                let error = proxy.running().set_rules(rules).expect_err(&format!("a step on {name} was taken: {step}"));
                assert!(error.starts_with("rewrite#0: step 0: ") && error.contains(&name.to_ascii_lowercase()) && error.contains("frames"), "{error}");
            }
        }
    }
    proxy.running().set_rules(Rules::from_json(&json!({"version": 1, "rewrite": [{"match": {"path": "/cl"}, "steps": [{"where": "response", "what": "header", "op": "replace", "find": "10", "value": "2"}]}]})).unwrap()).unwrap();
    // Two requests on one connection: each answer is the site's, whole.
    let mut io = proxy.connect().await;
    for _ in 0..2 {
        io.write_all(get(&origin, "/cl", "").as_bytes()).await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(5), read_response(&mut io, "GET")).await.expect("no answer").unwrap();
        assert_eq!((res.status, res.header("content-length").as_deref(), &res.body[..]), (200, Some("10"), &b"0123456789"[..]), "{}", res.head);
    }
}
