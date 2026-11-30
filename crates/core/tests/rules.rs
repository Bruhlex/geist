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
use geist_core::{Config, Control, Proxy, RulesConfig};

/// A proxy whose rule file holds `rules`.
async fn proxy_with(rules: Value, configure: impl FnOnce(&mut Config)) -> TestProxy {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path());
    configure(&mut cfg);
    let file = tmp.path().join("rules.json");
    std::fs::write(&file, rules.to_string()).unwrap();
    let running = Proxy::start_with_rules(cfg, RulesConfig { file: Some(file) }).await.unwrap();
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
        let rules = RulesConfig { file: named.then(|| file.clone()) };
        async move { (if named { Proxy::start_with_rules(cfg, rules).await } else { Proxy::start(cfg).await }, file) }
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
    let running = Proxy::start_with_rules(test_config(tmp.path()), RulesConfig { file: Some(file.clone()) }).await.unwrap();
    let proxy = TestProxy { addr: running.http_addr(), running: Some(running), tmp };
    assert_eq!((proxy.running().rules(), file.exists()), (Rules::default(), false));
    assert_eq!(h1(&proxy, &get(&origin, "/ads/1", "")).await.status, 200);
    proxy.running().set_rules(Rules::from_json(&json!({"version": 1, "block_cookies": {"on": true}})).unwrap()).unwrap();
    assert!(Rules::load(&file).unwrap().block_cookies.on);
}
