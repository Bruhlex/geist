//! The Data API: what it answers about a session a real run wrote, whom it refuses, and
//! that its clients cannot hold up the proxy.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use geist_core::api::{self, Options};
use geist_core::http1::Header;
use geist_core::marks::{self, Mark};
use geist_core::session::{ExchangeMeta, Outcome, Session, TunnelRecord};
use geist_core::{Config, Proxy};

use common::{RawResponse, connect_through, noise, origin_raw_h1, origin_tls, raw_exchange, read_to_close, start_proxy, tls_connect};

/// One request to the API, as written. No answer of the API may ever carry a CORS header:
/// that is checked on every response these tests see.
async fn send(api: SocketAddr, request: &str) -> RawResponse {
    let method = request.split(' ').next().unwrap().to_string();
    let res = raw_exchange(api, &method, request.as_bytes()).await;
    for header in &res.headers {
        assert!(!header.name.to_ascii_lowercase().starts_with("access-control-"), "a CORS header in {}", res.head);
    }
    assert_eq!(res.header("connection").as_deref(), Some("close"), "{}", res.head);
    assert_eq!(res.header("content-type").as_deref(), Some("application/json"), "{}", res.head);
    assert_eq!(res.header("x-content-type-options").as_deref(), Some("nosniff"), "{}", res.head);
    res
}

/// `GET path` as a local script sends it.
async fn get(api: SocketAddr, path: &str) -> RawResponse {
    send(api, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: */*\r\n\r\n", api.port())).await
}

fn body_json(res: &RawResponse) -> Value {
    serde_json::from_slice(&res.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&res.body)))
}

/// The JSON of a `200`.
async fn ok(api: SocketAddr, path: &str) -> Value {
    let res = get(api, path).await;
    assert_eq!(res.status, 200, "{path}: {}{}", res.head, String::from_utf8_lossy(&res.body));
    body_json(&res)
}

/// A refusal: its status, with a body of exactly `{"error": "<text>"}`; the text.
async fn refused(api: SocketAddr, request: &str, status: u16) -> String {
    let res = send(api, request).await;
    assert_eq!(res.status, status, "{request:?}: {}{}", res.head, String::from_utf8_lossy(&res.body));
    let body = body_json(&res);
    let fields = body.as_object().unwrap();
    assert_eq!(fields.keys().collect::<Vec<_>>(), ["error"], "{body}");
    body["error"].as_str().unwrap().to_string()
}

async fn not_found(api: SocketAddr, path: &str) -> String {
    refused(api, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", api.port()), 404).await
}

fn keys(value: &Value) -> Vec<&str> {
    value.as_object().unwrap_or_else(|| panic!("not an object: {value}")).keys().map(String::as_str).collect()
}

const ENTRY_KEYS: [&str; 23] = [
    "id",
    "url",
    "clientAddr",
    "remoteAddr",
    "httpVersion",
    "transactionType",
    "isPush",
    "request",
    "response",
    "isWebSocket",
    "tls",
    "http2",
    "connectionId",
    "timings",
    "process",
    "outcome",
    "error",
    "identity",
    "notes",
    "upstream",
    "bookmarked",
    "highlight",
    "struck",
];
const TIMING_KEYS: [&str; 8] = ["startedAt", "blocked", "dns", "connect", "ssl", "send", "wait", "receive"];

fn unix_ms(rfc3339: &str) -> i64 {
    let t = time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339).unwrap();
    (t.unix_timestamp_nanos() / 1_000_000) as i64
}

/// A session with one HTTP/1 exchange (plain, with both bodies), two HTTP/2 exchanges on
/// one connection, and a third on that connection that the site never answers.
struct Run {
    proxy: common::TestProxy,
    api: SocketAddr,
    h1: common::RawOrigin,
    h2: common::TlsOrigin,
    /// Whatever keeps the HTTP/2 connection and its unanswered stream open.
    _open: Box<dyn std::any::Any + Send>,
}

const H1_RESPONSE_BODY: usize = 1000;

/// Reads a response body to its end: an exchange is complete when the client took all of it.
async fn drain(mut recv: h2::RecvStream) {
    while let Some(chunk) = recv.data().await {
        let _ = recv.flow_control().release_capacity(chunk.unwrap().len());
    }
}

async fn recorded_run(configure: impl FnOnce(&mut Config)) -> Run {
    let h1 = origin_raw_h1();
    let h2 = origin_tls(&["h2"]);
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Site: yes\r\nContent-Length: {H1_RESPONSE_BODY}\r\n\r\n").into_bytes();
    response.extend_from_slice(&noise(H1_RESPONSE_BODY));
    h1.respond_with(response);
    let root = h2.root_pem.clone();
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(root);
        cfg.api = Some("127.0.0.1:0".parse().unwrap());
        configure(cfg);
    })
    .await;
    let api = proxy.running().api_addr().expect("the API was asked for");

    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nX-MiXed-Case: One\r\nuser-agent: test\r\nX-MiXed-Case: Two\r\nContent-Length: 5\r\n\r\nhello",
        h1.url("/submit?a=1"),
        h1.authority()
    );
    assert_eq!(raw_exchange(proxy.addr, "POST", request.as_bytes()).await.status, 200);
    proxy.entries(1).await;

    let tcp = connect_through(proxy.addr, &h2.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    let (mut send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let first = http::Request::builder().method("GET").uri(h2.url("/two?x=1")).header("x-one", "1").body(()).unwrap();
    let (response, _) = send.send_request(first, true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    drain(response.into_body()).await;
    proxy.entries(2).await;
    let second = http::Request::builder().method("POST").uri(h2.url("/echo")).header("x-two", "2").body(()).unwrap();
    let (response, mut stream) = send.send_request(second, false).unwrap();
    stream.send_data(Bytes::from_static(b"echo me"), true).unwrap();
    drain(response.await.unwrap().into_body()).await;
    proxy.entries(3).await;
    // The site never answers `/hang`: this one stays in flight.
    let third = http::Request::builder().method("GET").uri(h2.url("/hang")).body(()).unwrap();
    let hanging = send.send_request(third, true).unwrap();
    for _ in 0..200 {
        if proxy.reader().entries().unwrap().len() == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(proxy.reader().entries().unwrap().len(), 4, "the request in flight is not in the index");
    Run { proxy, api, h1, h2, _open: Box::new((send, hanging)) }
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_and_entries_say_what_the_run_recorded() {
    let run = recorded_run(|_| {}).await;
    let (api, reader) = (run.api, run.proxy.reader());
    let id = run.proxy.session_dir().file_name().unwrap().to_str().unwrap().to_string();
    let raw = |seq: u64| -> Value { serde_json::from_str(&reader.raw_json(seq).unwrap()).unwrap() };

    // Sessions: a list, one of them, and `active` for the one that is running.
    let session = json!({"id": id, "name": id, "entryIds": ["000001", "000002", "000003", "000004"]});
    assert_eq!(ok(api, "/sessions").await, json!([session]));
    assert_eq!(ok(api, &format!("/sessions/{id}")).await, session);
    assert_eq!(ok(api, "/sessions/active").await, session);
    assert_eq!(keys(&ok(api, "/sessions/active").await), ["id", "name", "entryIds"]);

    // Whose the connection was is found out beside it and may come a moment later. (Where
    // the proxy can tell: on macOS, and it is this test.)
    let conn1 = || -> Value { serde_json::from_str(&reader.connection_json(1).unwrap()).unwrap() };
    for _ in 0..400 {
        if !cfg!(target_os = "macos") || conn1()["process"].is_object() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let process = conn1()["process"].clone();
    assert_eq!(process.is_object(), cfg!(target_os = "macos"), "{process}");
    if cfg!(target_os = "macos") {
        assert_eq!((process["pid"].as_u64(), keys(&process)), (Some(u64::from(std::process::id())), vec!["pid", "name", "path"]));
    }

    // The HTTP/1 exchange, whole: every field, in this order, with the run's values.
    let one = ok(api, &format!("/sessions/{id}/entries/000001")).await;
    let raw1 = raw(1);
    let client: SocketAddr = raw1["client"].as_str().unwrap().parse().unwrap();
    assert_eq!(keys(&one), ENTRY_KEYS);
    assert_eq!(keys(&one["request"]), ["method", "path", "httpVersion", "headers", "bodySize", "body"]);
    assert_eq!(keys(&one["response"]), ["httpVersion", "statusCode", "statusText", "headers", "bodySize", "body"]);
    assert_eq!(keys(&one["timings"]), TIMING_KEYS);
    let expected = json!({
        "id": "000001",
        "url": run.h1.url("/submit?a=1"),
        "clientAddr": {"ip": "127.0.0.1", "port": client.port()},
        "remoteAddr": {"ip": "127.0.0.1", "port": run.h1.authority().rsplit(':').next().unwrap().parse::<u16>().unwrap()},
        "httpVersion": "HTTP/1.1",
        "transactionType": "request",
        "isPush": false,
        "request": {
            "method": "POST",
            "path": "/submit?a=1",
            "httpVersion": "HTTP/1.1",
            // Order and casing as the client wrote them, a name as often as it was sent.
            "headers": [["Host", run.h1.authority()], ["X-MiXed-Case", "One"], ["user-agent", "test"], ["X-MiXed-Case", "Two"], ["Content-Length", "5"]],
            "bodySize": 5,
            "body": BASE64.encode("hello"),
        },
        "response": {
            "httpVersion": "HTTP/1.1",
            "statusCode": 200,
            "statusText": null,
            "headers": raw1["res_headers"],
            "bodySize": H1_RESPONSE_BODY,
            "body": BASE64.encode(noise(H1_RESPONSE_BODY)),
        },
        "isWebSocket": false,
        "tls": null,
        "http2": null,
        "connectionId": "000001",
        "timings": {
            "startedAt": unix_ms(raw1["start"].as_str().unwrap()),
            "blocked": raw1["timings"]["blocked"],
            "dns": null,
            "connect": null,
            "ssl": null,
            "send": raw1["timings"]["send"],
            "wait": raw1["timings"]["wait"],
            "receive": raw1["timings"]["receive"],
        },
        "process": process,
        "outcome": "complete",
        "error": null,
        "identity": raw1.get("identity").cloned().unwrap_or(Value::Null),
        "notes": raw1["notes"],
        "upstream": raw1["upstream"],
        "bookmarked": false,
        "highlight": null,
        "struck": false,
    });
    assert_eq!(one, expected);
    assert!(one["response"]["headers"].as_array().unwrap().contains(&json!(["x-site", "yes"])), "{}", one["response"]);
    assert!(one["timings"]["wait"].is_number() && one["timings"]["startedAt"].as_i64().unwrap() > 1_700_000_000_000, "{}", one["timings"]);
    // The body is the bytes as they were on the wire.
    assert_eq!(BASE64.decode(one["response"]["body"].as_str().unwrap()).unwrap(), noise(H1_RESPONSE_BODY));
    // An id is a number, with or without its leading zeros.
    assert_eq!(ok(api, "/sessions/active/entries/1").await, one);

    // The HTTP/2 exchanges: the connection's TLS facts and their place on it.
    let two = ok(api, "/sessions/active/entries/000002").await;
    let conn = raw(2)["conn"].as_u64().unwrap();
    assert_eq!(conn, 2, "the plain connection was 1, the tunnel is 2");
    let record: Value = serde_json::from_str(&reader.connection_json(conn).unwrap()).unwrap();
    let hello = &record["client_hello"];
    assert_eq!(keys(&two), ENTRY_KEYS);
    assert_eq!(keys(&two["tls"]), ["connectionId", "tlsVersion", "cipherSuite", "ja3", "ja4"]);
    assert_eq!(
        two["tls"],
        json!({
            "connectionId": "000002",
            "tlsVersion": record["server"]["version"],
            "cipherSuite": record["server"]["cipher_suite"],
            "ja3": {"string": hello["ja3"], "hash": hello["ja3_hash"]},
            "ja4": {"raw": hello["ja4_r"], "hashed": hello["ja4"]},
        })
    );
    assert_eq!(two["tls"]["tlsVersion"], 0x0304, "the test client speaks TLS 1.3");
    assert!(two["tls"]["cipherSuite"].as_u64().unwrap() > 0);
    assert_eq!(two["tls"]["ja3"]["hash"].as_str().unwrap().len(), 32);
    assert!(two["tls"]["ja3"]["string"].as_str().unwrap().starts_with("771,"));
    assert!(two["tls"]["ja4"]["hashed"].as_str().unwrap().starts_with("t13"), "{}", two["tls"]);
    assert_eq!(two["http2"], json!({"connectionId": "000002", "streamId": 1}));
    assert_eq!(keys(&two["http2"]), ["connectionId", "streamId"]);
    assert_eq!(two["connectionId"], "000002");
    assert_eq!((two["url"].as_str(), two["httpVersion"].as_str()), (Some(run.h2.url("/two?x=1").as_str()), Some("HTTP/2.0")));
    assert_eq!((two["request"]["method"].as_str(), two["request"]["path"].as_str()), (Some("GET"), Some("/two?x=1")));
    // The header block as it was on the wire: the pseudo-headers first, in the client's order.
    assert_eq!(two["request"]["headers"], raw(2)["req_headers"]);
    let names: Vec<&str> = two["request"]["headers"].as_array().unwrap().iter().map(|h| h[0].as_str().unwrap()).collect();
    assert!(names[0].starts_with(':') && names.contains(&":path") && names.last() == Some(&"x-one"), "{names:?}");
    assert_eq!((two["request"]["bodySize"].as_u64(), &two["request"]["body"]), (Some(0), &Value::Null));
    assert_eq!(two["response"]["statusCode"], 200);
    assert_eq!(two["response"]["body"], BASE64.encode("ok"));
    assert_eq!(two["outcome"], "complete");

    let three = ok(api, "/sessions/active/entries/3").await;
    assert_eq!(three["http2"], json!({"connectionId": "000002", "streamId": 3}));
    assert_eq!(three["tls"], two["tls"], "one connection, one handshake");
    assert_eq!(three["request"]["body"], BASE64.encode("echo me"));
    assert_eq!(three["response"]["body"], BASE64.encode("echo me"));

    // The one in flight: there, without a response.
    let four = ok(api, "/sessions/active/entries/000004").await;
    assert_eq!(keys(&four), ENTRY_KEYS);
    assert_eq!((&four["response"], four["outcome"].as_str()), (&Value::Null, Some("in flight")));
    assert_eq!(four["http2"], json!({"connectionId": "000002", "streamId": 5}));
    assert_eq!(four["url"], run.h2.url("/hang").as_str());
    assert_eq!(four["timings"]["receive"], Value::Null);
    // `active` is the newest entry.
    assert_eq!(ok(api, "/sessions/active/entries/active").await["id"], "000004");

    // The list leaves the bodies out (their sizes stay) unless asked for them.
    let without = |mut entry: Value| -> Value {
        entry["request"].as_object_mut().unwrap().remove("body");
        if let Some(response) = entry["response"].as_object_mut() {
            response.remove("body");
        }
        entry
    };
    let list = ok(api, &format!("/sessions/{id}/entries")).await;
    // The exchange in flight may have moved on between two requests in nothing but its notes.
    assert_eq!(list.as_array().unwrap().len(), 4);
    assert_eq!(list[0], without(one.clone()));
    assert_eq!(list[1], without(two.clone()));
    assert_eq!(list[2], without(three.clone()));
    assert_eq!((list[3]["id"].as_str(), &list[3]["response"]), (Some("000004"), &Value::Null));
    assert_eq!(keys(&list[0]["request"]), ["method", "path", "httpVersion", "headers", "bodySize"]);
    assert_eq!(keys(&list[0]["response"]), ["httpVersion", "statusCode", "statusText", "headers", "bodySize"]);
    let with = ok(api, "/sessions/active/entries?bodies=1").await;
    assert_eq!((&with[0], &with[1], &with[2]), (&one, &two, &three));
    // And one entry can be had without them.
    assert_eq!(ok(api, "/sessions/active/entries/1?bodies=0").await, without(one.clone()));
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_give_their_handshake_and_their_frames() {
    let run = recorded_run(|_| {}).await;
    let (api, reader) = (run.api, run.proxy.reader());
    let id = run.proxy.session_dir().file_name().unwrap().to_str().unwrap().to_string();
    let recorded = |kind: &str, stream: Option<u64>| -> Vec<Value> {
        let all = reader.connection_events(2).unwrap();
        all.into_iter().filter(|e| e["kind"] == kind && stream.is_none_or(|s| e["stream"].as_u64().unwrap_or(0) == s)).collect()
    };

    // The handshake, as the events that were recorded, in order.
    let tls = ok(api, "/tls/000002").await;
    let events: Vec<&str> = tls.as_array().unwrap().iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(events, ["client_hello", "server_hello", "certificate", "finished"]);
    assert!(tls.as_array().unwrap().iter().all(|e| e["kind"] == "tls" && e["t"].is_string()));
    // Nothing of HTTP/2 that the handshake's log is being appended to meanwhile.
    assert_eq!(tls, Value::Array(recorded("tls", None)));
    assert_eq!(ok(api, "/tls/2").await, tls);
    assert_eq!(ok(api, &format!("/tls/2?session={id}")).await, tls);
    assert_eq!(ok(api, "/tls/2?session=active").await, tls);
    // A connection without TLS had no handshake.
    assert_eq!(ok(api, "/tls/1").await, json!([]));

    // The streams of the HTTP/2 connection; 0 is the connection itself.
    assert_eq!(ok(api, "/http2/2").await, json!([0, 1, 3, 5]));
    assert_eq!(ok(api, &format!("/http2/000002?session={id}")).await, json!([0, 1, 3, 5]));
    assert_eq!(ok(api, "/http2/1").await, json!([]));

    // One stream: every frame and state change, in order.
    let stream = ok(api, "/http2/2/streams/1").await;
    assert_eq!(stream, Value::Array(recorded("h2", Some(1))));
    let first = &stream[0];
    assert_eq!((first["type"].as_str(), first["dir"].as_str(), first["stream"].as_u64()), (Some("HEADERS"), Some("in"), Some(1)), "{first}");
    let names: Vec<&str> = first["headers"].as_array().unwrap().iter().map(|h| h[0].as_str().unwrap()).collect();
    assert!(names[0].starts_with(':') && names.contains(&"x-one"), "{names:?}");
    let all = stream.as_array().unwrap();
    assert!(all.iter().any(|e| e["state"] == "closed"), "{stream}");
    assert!(all.iter().any(|e| e["type"] == "DATA" && e["dir"] == "out"), "{stream}");
    assert!(all.iter().all(|e| e["kind"] == "h2" && e["stream"] == 1));
    // The stream that carried a request body.
    let third = ok(api, "/http2/2/streams/3").await;
    assert!(third.as_array().unwrap().iter().any(|e| e["type"] == "DATA" && e["dir"] == "in"), "{third}");
    // The connection level: SETTINGS both ways.
    let zero = ok(api, "/http2/2/streams/0").await;
    let settings: Vec<&str> = zero.as_array().unwrap().iter().filter(|e| e["type"] == "SETTINGS").map(|e| e["dir"].as_str().unwrap()).collect();
    assert!(settings.contains(&"in") && settings.contains(&"out"), "{zero}");
    assert!(zero.as_array().unwrap().iter().all(|e| e["stream"].as_u64().unwrap_or(0) == 0));

    assert!(not_found(api, "/http2/2/streams/7").await.contains("stream 7"));
    assert!(not_found(api, "/http2/1/streams/1").await.contains("stream 1"));
    // Stream 0 is the connection: one that had no HTTP/2 said nothing there.
    assert_eq!(ok(api, "/http2/1/streams/0").await, json!([]));
    assert_eq!(ok(api, &format!("/http2/000001/streams/0?session={id}")).await, json!([]));
}

/// The record of a connection whole (its ClientHello byte for byte among it), and on each
/// exchange the address its request went to.
#[tokio::test(flavor = "multi_thread")]
async fn a_connections_record_and_the_address_of_the_site_are_served() {
    let run = recorded_run(|_| {}).await;
    let (api, reader) = (run.api, run.proxy.reader());
    let id = run.proxy.session_dir().file_name().unwrap().to_str().unwrap().to_string();

    // As it is stored, whatever is in it.
    let stored: Value = serde_json::from_str(&reader.connection_json(2).unwrap()).unwrap();
    let record = ok(api, "/connections/2").await;
    assert_eq!(record, stored);
    assert_eq!(keys(&record), keys(&stored), "the keys are in another order than in the file");
    assert!(record["client_hello"]["raw"].is_string() && record["h2"]["settings"].is_array(), "{record}");
    assert_eq!(ok(api, &format!("/connections/000002?session={id}")).await, stored);
    assert_eq!(ok(api, "/connections/2?session=active").await, stored);
    // A connection without TLS has a record too.
    let plain = ok(api, "/connections/1").await;
    assert_eq!((plain["conn"].as_u64(), &plain["client_hello"]), (Some(1), &Value::Null));
    // What is not there, and who is not answered: as everywhere else.
    assert!(not_found(api, "/connections/9").await.contains("no connection"));
    assert!(not_found(api, "/connections/2?session=nope").await.contains("no session"));
    for not_an_id in ["/connections/x", "/connections/..%2f000002", "/connections/2/", "/connections", "/connections/2.json"] {
        not_found(api, not_an_id).await;
    }
    let port = api.port();
    assert!(refused(api, &format!("GET /connections/2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n\r\n"), 403).await.contains("Origin"));
    refused(api, &format!("GET /connections/2 HTTP/1.1\r\nHost: evil.test:{port}\r\n\r\n"), 403).await;
    refused(api, &format!("POST /connections/2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\n"), 405).await;

    // Where each request went: the address the upstream client's connection led to.
    let address = |authority: String| {
        let addr: SocketAddr = authority.parse().unwrap();
        json!({"ip": addr.ip().to_string(), "port": addr.port()})
    };
    let entries = ok(api, "/sessions/active/entries").await;
    assert_eq!(entries[0]["remoteAddr"], address(run.h1.authority()));
    assert_eq!(entries[1]["remoteAddr"], address(run.h2.authority()));
    assert_eq!(ok(api, "/sessions/active/entries/3").await["remoteAddr"], address(run.h2.authority()));
    // Not known before the site has answered.
    assert_eq!(entries[3]["remoteAddr"], Value::Null);
    let raw: Value = serde_json::from_str(&reader.raw_json(1).unwrap()).unwrap();
    assert_eq!(raw["remote_addr"], run.h1.authority().as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_not_there_is_404_and_only_get_is_answered() {
    let run = recorded_run(|_| {}).await;
    let api = run.api;
    for path in [
        "/",
        "/nothing",
        "/sessions/",
        "/sessions/nope",
        "/sessions/nope/entries",
        "/sessions/active/entries/999",
        "/sessions/active/entries/0",
        "/sessions/active/entries/abc",
        "/sessions/active/entries/999/websocket",
        "/sessions/active/bookmarks",
        "/tls",
        "/tls/99",
        "/tls/abc",
        "/tls/2?session=nope",
        "/http2/99",
        "/http2/99/streams/1",
        "/http2/2/streams/x",
        "/http2/2/streams",
    ] {
        let error = not_found(api, path).await;
        assert!(!error.is_empty(), "{path}");
    }
    let host = format!("127.0.0.1:{}", api.port());
    // What narrows the list by its marks is answered: nothing is marked in this run, so
    // each of them is the empty list — not `501`, and never the whole list.
    for query in ["selected", "bookmarked", "highlighted=red,strikethrough", "highlighted", "bodies=1&selected"] {
        assert_eq!(ok(api, &format!("/sessions/active/entries?{query}")).await, json!([]), "{query}");
    }
    // A colour there is none of is a question that makes no sense.
    for query in ["highlighted=teal", "highlighted=red,,blue", "highlighted=Red", "highlighted=red,struck"] {
        let error = refused(api, &format!("GET /sessions/active/entries?{query} HTTP/1.1\r\nHost: {host}\r\n\r\n"), 400).await;
        assert!(error.contains("strikethrough") && error.contains("purple"), "{error}");
    }
    for method in ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
        let res = send(api, &format!("{method} /sessions HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n")).await;
        assert_eq!(res.status, 405, "{method}: {}", res.head);
        assert_eq!(res.header("allow").as_deref(), Some("GET"), "{}", res.head);
        if method != "HEAD" {
            assert!(body_json(&res)["error"].is_string());
        }
    }
    // A request body is not read, whatever it says.
    let res = send(api, &format!("POST /sessions HTTP/1.1\r\nHost: {host}\r\nContent-Length: 11\r\n\r\n{{\"a\":\"b\"}}  ")).await;
    assert_eq!(res.status, 405);
    // Nothing was written by any of it.
    assert_eq!(run.proxy.reader().entries().unwrap().len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_web_page_cannot_read_it() {
    let run = recorded_run(|_| {}).await;
    let api = run.api;
    let port = api.port();
    let with = |headers: &str| format!("GET /sessions HTTP/1.1\r\n{headers}\r\n");

    // The three names this machine has for itself, with the port: those are answered.
    for host in [format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("LocalHost:{port}"), format!("[::1]:{port}")] {
        assert_eq!(send(api, &with(&format!("Host: {host}\r\n"))).await.status, 200, "{host}");
    }
    // Any other name is a page that had its own name resolve to this machine (DNS
    // rebinding), or a request that is not for this server at all.
    for host in [
        "attacker.example".to_string(),
        format!("attacker.example:{port}"),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        format!("127.0.0.1:{}", port.wrapping_add(1)),
        format!("localhost.:{port}"),
        format!("127.0.0.1.attacker.example:{port}"),
        format!("0.0.0.0:{port}"),
        format!("127.1:{port}"),
        format!("user@127.0.0.1:{port}"),
        String::new(),
    ] {
        let error = refused(api, &with(&format!("Host: {host}\r\n")), 403).await;
        assert!(error.contains("Host"), "{host}: {error}");
    }
    // No Host, and two of them.
    refused(api, "GET /sessions HTTP/1.0\r\n\r\n", 403).await;
    refused(api, &with(&format!("Host: 127.0.0.1:{port}\r\nHost: attacker.example\r\n")), 403).await;
    refused(api, &with(&format!("Host: attacker.example\r\nHost: 127.0.0.1:{port}\r\n")), 403).await;
    // The name in an absolute request target does not get around it.
    refused(api, &format!("GET http://127.0.0.1:{port}/sessions HTTP/1.1\r\nHost: attacker.example\r\n\r\n"), 403).await;
    refused(api, &format!("GET http://attacker.example/sessions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"), 400).await;

    // A request that says where it comes from comes from a web page: refused, whatever
    // the origin, the API's own included.
    let host = format!("Host: 127.0.0.1:{port}\r\n");
    for origin in ["https://attacker.example", "null", &format!("http://127.0.0.1:{port}"), &format!("http://localhost:{port}"), ""] {
        let error = refused(api, &with(&format!("{host}Origin: {origin}\r\n")), 403).await;
        assert!(error.contains("Origin"), "{error}");
    }
    refused(api, &with(&format!("{host}origin: https://attacker.example\r\n")), 403).await;
    // The preflight of a cross-origin request gets no permission (and no CORS header: `send`
    // checks that on every answer).
    let preflight = format!("OPTIONS /sessions HTTP/1.1\r\n{host}Origin: https://attacker.example\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: x-a\r\n\r\n");
    refused(api, &preflight, 403).await;
    // What a browser says about a request a page made without an Origin (an <img>, a
    // <script src>): refused as well. A browser's own navigation is not.
    for site in ["cross-site", "same-site", "same-origin"] {
        let error = refused(api, &with(&format!("{host}Sec-Fetch-Site: {site}\r\n")), 403).await;
        assert!(error.contains("Sec-Fetch-Site"), "{error}");
    }
    assert_eq!(send(api, &with(&format!("{host}Sec-Fetch-Site: none\r\n"))).await.status, 200);

    // What is answered tells a browser not to treat it as anything but JSON and not to keep it.
    let res = get(api, "/sessions").await;
    assert_eq!(res.header("cache-control").as_deref(), Some("no-store"), "{}", res.head);
    assert_eq!(res.header("cross-origin-resource-policy").as_deref(), Some("same-origin"), "{}", res.head);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_names_ids_never_files() {
    let run = recorded_run(|_| {}).await;
    let api = run.api;
    // A session beside the one that is served, and a file beside both.
    let sibling = run.proxy.tmp.path().join("sibling");
    write_session(&sibling, 1);
    std::fs::write(run.proxy.tmp.path().join("secret.json"), b"{\"secret\":true}").unwrap();
    let outside = sibling.to_str().unwrap().replace('/', "%2f");

    for path in [
        "/sessions/..".to_string(),
        "/sessions/../sibling".to_string(),
        "/sessions/sibling".to_string(),
        "/sessions/%2e%2e".to_string(),
        "/sessions/%2e%2e%2fsibling".to_string(),
        "/sessions/%2e%2e%2fsibling/entries".to_string(),
        "/sessions/..%2fsibling/entries/1".to_string(),
        "/sessions/session%2f..%2fsibling/entries/1".to_string(),
        format!("/sessions/{outside}"),
        format!("/sessions/{outside}/entries/1"),
        "/sessions/active/entries/..%2f..%2fsecret".to_string(),
        "/sessions/active/entries/1%2f..%2f..%2f..%2fsecret".to_string(),
        "/sessions/active/entries/../../../secret.json".to_string(),
        "/sessions/active/entries/000001.json".to_string(),
        "/sessions/active/entries/%30%30%30%30%30%31%00".to_string(),
        "/sessions/active/entries/+1".to_string(),
        "/sessions/active/entries/-1".to_string(),
        "/sessions/active/entries/1e0".to_string(),
        "/sessions/active/entries/99999999999999999999999999".to_string(),
        "/tls/..%2f1".to_string(),
        "/tls/1%2f..%2f..%2f000001".to_string(),
        "/tls/1?session=..".to_string(),
        "/tls/1?session=..%2fsibling".to_string(),
        "/tls/1?session=sibling".to_string(),
        format!("/tls/1?session={outside}"),
        "/http2/..%2f2".to_string(),
        "/http2/2/streams/..%2f1".to_string(),
        "/http2/2/streams/-1".to_string(),
        "//sessions".to_string(),
        "/sessions//entries".to_string(),
        "/%2e%2e/sessions".to_string(),
    ] {
        let res = get(api, &path).await;
        assert_eq!(res.status, 404, "{path}: {}{}", res.head, String::from_utf8_lossy(&res.body));
        let text = String::from_utf8_lossy(&res.body);
        assert!(!text.contains("secret") || path.contains("secret"), "{path}: {text}");
        assert!(!text.contains(run.proxy.tmp.path().to_str().unwrap()) || path.contains("%2f"), "{path}: {text}");
    }
    // An id may be written with escapes; it is still only compared.
    let id = run.proxy.session_dir().file_name().unwrap().to_str().unwrap().to_string();
    let escaped: String = id.bytes().map(|b| format!("%{b:02X}")).collect();
    assert_eq!(ok(api, &format!("/sessions/{escaped}")).await["id"], id.as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn it_listens_on_this_machine_only_or_not_at_all() {
    for addr in ["0.0.0.0:0", "192.0.2.1:7777", "[::]:0"] {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = common::test_config(tmp.path());
        cfg.api = Some(addr.parse().unwrap());
        let error = Proxy::start(cfg).await.err().expect("started with the API open to the network");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
        assert!(error.to_string().contains("loopback"), "{error}");
        // A start that is refused leaves nothing behind.
        assert!(!tmp.path().join("session").exists() && !tmp.path().join("ca").exists());

        let dir = tmp.path().join("stored");
        write_session(&dir, 1);
        let error = api::serve(addr.parse().unwrap(), vec![dir], Options::default()).err().expect("served to the network");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
    }

    // On loopback, IPv6 as well.
    let proxy = start_proxy(|cfg| cfg.api = Some("[::1]:0".parse().unwrap())).await;
    let api = proxy.running().api_addr().unwrap();
    assert!(api.ip().is_loopback() && api.is_ipv6());
    let res = send(api, &format!("GET /sessions HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n", api.port())).await;
    assert_eq!(res.status, 200);
    // Without the API asked for there is none.
    let quiet = start_proxy(|_| {}).await;
    assert_eq!(quiet.running().api_addr(), None);

    // The port is this server's alone: nothing else can be bound beside it, not even by a
    // socket that offers to share (SO_REUSEPORT).
    let proxy = start_proxy(|cfg| cfg.api = Some("127.0.0.1:0".parse().unwrap())).await;
    let api = proxy.running().api_addr().unwrap();
    let sharing = || {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_reuseport(true).unwrap();
        socket
    };
    // (That such a socket does get a port beside one that offers the same:)
    let first = sharing();
    first.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    sharing().bind(first.local_addr().unwrap()).expect("two sockets with SO_REUSEPORT share a port");
    let second = sharing();
    let error = second.bind(api).err().expect("a second socket was bound to the API's port");
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);

    // It ends with the proxy.
    let mut proxy = proxy;
    proxy.running.take().unwrap().stop().await;
    assert!(TcpStream::connect(api).await.is_err(), "the API outlived the proxy");
}

#[tokio::test(flavor = "multi_thread")]
async fn silent_and_slow_clients_are_dropped_and_hold_up_nothing() {
    let run = recorded_run(|cfg| cfg.limits.head = Duration::from_secs(1)).await;
    let api = run.api;
    // More clients than the API serves at once (16), none of which finishes a request:
    // half say nothing, half stop in the middle of a head.
    let mut stuck = Vec::new();
    for i in 0..40 {
        let mut tcp = TcpStream::connect(api).await.unwrap();
        if i % 2 == 1 {
            tcp.write_all(b"GET /sessions HTTP/1.1\r\nHost: 127.0.0.1").await.unwrap();
        }
        stuck.push(tcp);
    }
    // The proxy goes on as if they were not there.
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", run.h1.url("/meanwhile"), run.h1.authority());
    let started = std::time::Instant::now();
    assert_eq!(raw_exchange(run.proxy.addr, "GET", request.as_bytes()).await.status, 200);
    assert!(started.elapsed() < Duration::from_millis(800), "the proxy waited for the API's clients: {:?}", started.elapsed());

    // Each of them is let go of after the head timeout, with a 408 or nothing.
    let all = tokio::time::timeout(Duration::from_secs(10), async {
        let mut said = Vec::new();
        for mut tcp in stuck {
            said.push(read_to_close(&mut tcp).await);
        }
        said
    })
    .await
    .expect("clients that never finish a request were kept");
    for said in &all {
        assert!(said.is_empty() || said.starts_with(b"HTTP/1.1 408 "), "{}", String::from_utf8_lossy(said));
    }
    // And the API answers the next one.
    assert_eq!(ok(api, "/sessions").await[0]["entryIds"].as_array().unwrap().len(), 5);

    // A head that is too large is refused, not buffered.
    let large = format!("GET /sessions HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Fill: {}\r\n\r\n", api.port(), "a".repeat(70 * 1024));
    let mut tcp = TcpStream::connect(api).await.unwrap();
    let _ = tcp.write_all(large.as_bytes()).await;
    let said = read_to_close(&mut tcp).await;
    assert!(said.starts_with(b"HTTP/1.1 431 "), "{}", String::from_utf8_lossy(&said[..said.len().min(200)]));
}

/// A session written straight through the store: `n` small exchanges without a connection
/// record (as a stage 1 session has them).
fn write_session(dir: &Path, n: usize) -> std::sync::Arc<Session> {
    let session = Session::create(dir).unwrap();
    for i in 0..n {
        let mut record = session.begin(meta(&format!("https://stored.test/item/{i}"))).unwrap();
        record.response_head(200, vec![Header::new("content-type", b"text/plain")]);
        record.response_body(format!("item {i}").as_bytes()).unwrap();
        record.finish(Outcome::Complete).unwrap();
    }
    session
}

fn meta(url: &str) -> ExchangeMeta {
    ExchangeMeta {
        client: "127.0.0.1:50000".to_string(),
        host: "stored.test".to_string(),
        method: "GET".to_string(),
        url: url.to_string(),
        proto: "HTTP/1.1".to_string(),
        upstream: "profile:chrome_149".to_string(),
        req_headers: vec![Header::new("Host", b"stored.test"), Header::new("X-Bytes", &[0xff, 0xfe, b'a'])],
        req_headers_normalised: false,
        req_head_raw: None,
        conn: None,
        stream: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stored_sessions_are_served_without_a_proxy() {
    let tmp = tempfile::tempdir().unwrap();
    let (one, two) = (tmp.path().join("a").join("one"), tmp.path().join("b").join("two"));
    std::fs::create_dir_all(one.parent().unwrap()).unwrap();
    std::fs::create_dir_all(two.parent().unwrap()).unwrap();
    write_session(&one, 2);
    let session = write_session(&two, 1);
    // A tunnel is in the index and is no entry: it has no request and no response.
    session.tunnel(TunnelRecord { client: "127.0.0.1:50001".into(), host: "pinned.test:443".into(), reason: "passthrough".into(), via: None, conn: None, up_bytes: 1, down_bytes: 2, ms: 3 }).unwrap();
    // A failed exchange: no response.
    let record = session.begin(meta("https://stored.test/down")).unwrap();
    record.finish(Outcome::Failed("connect failed: refused".to_string())).unwrap();

    let server = api::serve("127.0.0.1:0".parse().unwrap(), vec![one.clone(), two.clone()], Options::default()).unwrap();
    let api = server.addr();
    // In the order given; `active` is the last.
    assert_eq!(
        ok(api, "/sessions").await,
        json!([{"id": "one", "name": "one", "entryIds": ["000001", "000002"]}, {"id": "two", "name": "two", "entryIds": ["000001", "000003"]}])
    );
    assert_eq!(ok(api, "/sessions/active").await["id"], "two");
    assert_eq!(ok(api, "/sessions/one/entries").await.as_array().unwrap().len(), 2);
    assert!(not_found(api, "/sessions/two/entries/2").await.contains("tunnel"));

    // A session from before connections were recorded: no TLS facts, no connection.
    let entry = ok(api, "/sessions/one/entries/2").await;
    assert_eq!(keys(&entry), ENTRY_KEYS);
    assert_eq!((&entry["tls"], &entry["http2"], &entry["connectionId"]), (&Value::Null, &Value::Null, &Value::Null));
    assert_eq!(entry["clientAddr"], json!({"ip": "127.0.0.1", "port": 50000}));
    // Nor where its request went: a session from before that was recorded.
    assert_eq!(entry["remoteAddr"], Value::Null);
    assert_eq!(entry["upstream"], "profile:chrome_149");
    assert_eq!(entry["response"]["body"], BASE64.encode("item 1"));
    // A header value that is not text is not made text: it is as the store has it.
    assert_eq!(entry["request"]["headers"], json!([["Host", "stored.test"], ["X-Bytes", {"base64": BASE64.encode([0xff, 0xfe, b'a'])}]]));
    let failed = ok(api, "/sessions/two/entries/active").await;
    assert_eq!((failed["id"].as_str(), failed["outcome"].as_str(), &failed["response"]), (Some("000003"), Some("failed"), &Value::Null));
    assert_eq!(failed["error"], "connect failed: refused");
    // Connections are looked for in the session that is named.
    assert!(not_found(api, "/tls/1?session=one").await.contains("connection"));

    // An exchange whose record is damaged is still listed, as what the index says, and
    // says what is wrong with it.
    std::fs::write(one.join("raw/000001.json"), b"{\"seq\":1,").unwrap();
    let list = ok(api, "/sessions/one/entries").await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(keys(&list[0])[..], ENTRY_KEYS[..]);
    assert_eq!((list[0]["url"].as_str(), list[0]["outcome"].as_str(), &list[0]["response"]), (Some("https://stored.test/item/0"), Some("unknown"), &Value::Null));
    assert!(list[0]["error"].as_str().unwrap().contains("raw/000001.json cannot be read"), "{}", list[0]);
    assert_eq!(list[1]["outcome"], "complete");

    // One entry asked for by its number is read from its own file: the index, which grows
    // with the session, is not gone through for it. (Emptied here, it is not missed.)
    std::fs::write(one.join("index.jsonl"), b"").unwrap();
    assert_eq!(ok(api, "/sessions/one/entries").await, json!([]));
    assert_eq!(ok(api, "/sessions/one/entries/000002").await, entry);
    assert_eq!(ok(api, "/sessions/one/entries/2?bodies=0").await["request"]["bodySize"], 0);
    assert!(not_found(api, "/sessions/one/entries/3").await.contains("no entry"));

    // What cannot be served is said at the start.
    let refuse = |sessions: Vec<std::path::PathBuf>| api::serve("127.0.0.1:0".parse().unwrap(), sessions, Options::default()).err().map(|e| e.to_string());
    assert!(refuse(vec![]).unwrap().contains("no session"));
    assert!(refuse(vec![tmp.path().join("a")]).unwrap().contains("not a session"));
    let same_name = tmp.path().join("c").join("one");
    std::fs::create_dir_all(same_name.parent().unwrap()).unwrap();
    write_session(&same_name, 1);
    assert!(refuse(vec![one.clone(), same_name]).unwrap().contains("two sessions named"));

    // Stopped is stopped.
    server.stop().await;
    assert!(TcpStream::connect(api).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn large_sessions_and_large_bodies_are_streamed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("large");
    let session = write_session(&dir, 1500);
    // One body far larger than anything the server holds at once.
    let big = noise(12 * 1024 * 1024 + 1);
    let mut record = session.begin(meta("https://stored.test/big")).unwrap();
    for chunk in big.chunks(1024 * 1024) {
        record.request_body(chunk).unwrap();
    }
    record.response_head(200, vec![]);
    for chunk in big.chunks(1024 * 1024) {
        record.response_body(chunk).unwrap();
    }
    record.finish(Outcome::Complete).unwrap();

    let options = Options { write_timeout: Duration::from_millis(500), ..Options::default() };
    let server = api::serve("127.0.0.1:0".parse().unwrap(), vec![dir], options).unwrap();
    let api = server.addr();

    // The list: every entry, no body, sent in pieces.
    let res = get(api, "/sessions/large/entries").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.header("transfer-encoding").as_deref(), Some("chunked"), "{}", res.head);
    let list = body_json(&res);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1501);
    assert_eq!((list[0]["id"].as_str(), list[1500]["id"].as_str()), (Some("000001"), Some("001501")));
    assert_eq!(list[1500]["response"]["bodySize"], big.len());
    assert!(list.iter().all(|e| e["request"].get("body").is_none() && e["response"].get("body").is_none()));
    assert!(res.body.len() < 2 * 1024 * 1024, "{} bytes for a list without bodies", res.body.len());

    // The entry: both bodies whole, whatever their size.
    let entry = ok(api, "/sessions/large/entries/1501").await;
    assert!(BASE64.decode(entry["request"]["body"].as_str().unwrap()).unwrap() == big, "the request body did not come back");
    assert!(BASE64.decode(entry["response"]["body"].as_str().unwrap()).unwrap() == big, "the response body did not come back");
    // And in the list when asked for.
    let with = ok(api, "/sessions/large/entries?bodies=1").await;
    assert_eq!(with[3]["response"]["body"], BASE64.encode("item 3"));
    assert_eq!(with[1500]["response"]["body"], entry["response"]["body"]);
    // An HTTP/1.0 client gets it unchunked, ended by the close.
    let old = send(api, &format!("GET /sessions/large/entries/1501 HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n\r\n", api.port())).await;
    assert_eq!((old.status, old.header("transfer-encoding")), (200, None));
    assert_eq!(body_json(&old), entry);

    // A client that asks and then does not read is let go of: it gets a beginning, not the
    // rest whenever it pleases.
    let mut tcp = TcpStream::connect(api).await.unwrap();
    tcp.write_all(format!("GET /sessions/large/entries/1501 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", api.port()).as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let got = read_to_close(&mut tcp).await;
    assert!(got.len() < 30 * 1024 * 1024 && !got.ends_with(b"0\r\n\r\n"), "{} bytes, whole", got.len());
    // Meanwhile and afterwards others are served.
    assert_eq!(ok(api, "/sessions/large").await["entryIds"].as_array().unwrap().len(), 1501);
    server.stop().await;
}

/// A stored session of six exchanges with these marks, served: 1 bookmarked, 2 red, 3 blue
/// and struck, 4 struck, 5 bookmarked and green, 6 nothing; 2 and 6 selected.
fn marked_session(tmp: &Path) -> (api::ApiServer, std::path::PathBuf) {
    let dir = tmp.join("marked");
    write_session(&dir, 6);
    marks::update(&dir, |m| {
        m.entries.insert(1, Mark { bookmark: true, ..Mark::default() });
        m.entries.insert(2, Mark { highlight: Some("red".into()), ..Mark::default() });
        m.entries.insert(3, Mark { highlight: Some("blue".into()), strike: true, ..Mark::default() });
        m.entries.insert(4, Mark { strike: true, ..Mark::default() });
        m.entries.insert(5, Mark { bookmark: true, highlight: Some("green".into()), strike: false });
        m.selection = vec![6, 2];
    })
    .unwrap();
    let server = api::serve("127.0.0.1:0".parse().unwrap(), vec![dir.clone()], Options::default()).unwrap();
    (server, dir)
}

/// The ids of the entries a list request answers with.
async fn listed(api: SocketAddr, query: &str) -> Vec<u64> {
    let list = ok(api, &format!("/sessions/active/entries{query}")).await;
    list.as_array().unwrap().iter().map(|entry| entry["id"].as_str().unwrap().parse().unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn bookmarked_filter_returns_only_bookmarked() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, dir) = marked_session(tmp.path());
    let api = server.addr();
    assert_eq!(listed(api, "").await, [1, 2, 3, 4, 5, 6]);
    // By presence, as powhttp has it: any value, or none.
    for query in ["?bookmarked", "?bookmarked=", "?bookmarked=1", "?bookmarked=true", "?bodies=0&bookmarked"] {
        assert_eq!(listed(api, query).await, [1, 5], "{query}");
    }
    // With the bodies, when they are asked for.
    let with_bodies = ok(api, "/sessions/active/entries?bookmarked&bodies=1").await;
    assert_eq!(with_bodies[1]["response"]["body"], BASE64.encode("item 4"));
    // Filters narrow each other.
    assert_eq!(listed(api, "?bookmarked&highlighted=green").await, [5]);
    assert_eq!(listed(api, "?bookmarked&selected").await, Vec::<u64>::new());
    // The file is read for every request: a mark made now is there for the next.
    marks::update(&dir, |m| m.entries.entry(6).or_default().bookmark = true).unwrap();
    assert_eq!(listed(api, "?bookmarked").await, [1, 5, 6]);
    assert_eq!(listed(api, "?bookmarked&selected").await, [6]);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn highlighted_filter_with_and_without_a_colour() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _dir) = marked_session(tmp.path());
    let api = server.addr();
    // Without a colour: every entry that has one. (One that is only struck has none.)
    assert_eq!(listed(api, "?highlighted").await, [2, 3, 5]);
    assert_eq!(listed(api, "?highlighted=").await, [2, 3, 5]);
    assert_eq!(listed(api, "?highlighted=red").await, [2]);
    assert_eq!(listed(api, "?highlighted=red,green").await, [2, 5]);
    assert_eq!(listed(api, "?highlighted=red%2Cblue").await, [2, 3]);
    assert_eq!(listed(api, "?highlighted=purple").await, Vec::<u64>::new());
    // `strikethrough` stands beside the colours in the list, as powhttp has it.
    assert_eq!(listed(api, "?highlighted=strikethrough").await, [3, 4]);
    assert_eq!(listed(api, "?highlighted=strikethrough,red").await, [2, 3, 4]);
    assert_eq!(listed(api, "?highlighted=gray,orange,pink,yellow").await, Vec::<u64>::new());
    let host = format!("127.0.0.1:{}", api.port());
    for query in ["highlighted=grey", "highlighted=red;blue", "highlighted=RED"] {
        refused(api, &format!("GET /sessions/active/entries?{query} HTTP/1.1\r\nHost: {host}\r\n\r\n"), 400).await;
    }
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn selected_filter_follows_the_selection() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, dir) = marked_session(tmp.path());
    let api = server.addr();
    // In the session's order, whatever the order things were selected in.
    assert_eq!(listed(api, "?selected").await, [2, 6]);
    assert_eq!(listed(api, "?selected=1").await, [2, 6]);
    assert_eq!(listed(api, "?selected&highlighted=red").await, [2]);
    marks::update(&dir, |m| m.selection = vec![4, 4, 99]).unwrap();
    assert_eq!(listed(api, "?selected").await, [4], "an entry is listed once, and one that is not there not at all");
    marks::update(&dir, |m| m.selection.clear()).unwrap();
    assert_eq!(listed(api, "?selected").await, Vec::<u64>::new());
    // Marks that cannot be read are no marks: the session is served all the same, and the
    // API, which writes nothing, leaves the file where it is.
    std::fs::write(dir.join("marks.json"), b"{\"version\":1,\"entr").unwrap();
    assert_eq!(listed(api, "?selected").await, Vec::<u64>::new());
    assert_eq!(listed(api, "?bookmarked").await, Vec::<u64>::new());
    assert_eq!(listed(api, "").await.len(), 6);
    assert!(dir.join("marks.json").exists() && !dir.join("marks.json.broken").exists());
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn entries_carry_their_marks() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, dir) = marked_session(tmp.path());
    let api = server.addr();
    let marks_of = |entry: &Value| (entry["bookmarked"].clone(), entry["highlight"].clone(), entry["struck"].clone());
    let want = [
        (json!(true), Value::Null, json!(false)),
        (json!(false), json!("red"), json!(false)),
        (json!(false), json!("blue"), json!(true)),
        (json!(false), Value::Null, json!(true)),
        (json!(true), json!("green"), json!(false)),
        (json!(false), Value::Null, json!(false)),
    ];
    let list = ok(api, "/sessions/active/entries").await;
    for (i, want) in want.iter().enumerate() {
        assert_eq!(keys(&list[i])[..], ENTRY_KEYS[..], "entry {}", i + 1);
        assert_eq!(&marks_of(&list[i]), want, "entry {} in the list", i + 1);
        // One entry asked for by its number, and with its bodies, says the same.
        let one = ok(api, &format!("/sessions/active/entries/{}", i + 1)).await;
        assert_eq!(keys(&one), ENTRY_KEYS);
        assert_eq!(&marks_of(&one), want, "entry {} alone", i + 1);
    }
    assert_eq!(marks_of(&ok(api, "/sessions/active/entries/active").await), want[5]);
    // As they are now, not as they were when the server started.
    marks::update(&dir, |m| {
        m.entries.remove(&3);
        m.entries.entry(6).or_default().highlight = Some("gray".into());
    })
    .unwrap();
    assert_eq!(marks_of(&ok(api, "/sessions/active/entries/3").await), (json!(false), Value::Null, json!(false)));
    assert_eq!(marks_of(&ok(api, "/sessions/active/entries/6").await), (json!(false), json!("gray"), json!(false)));
    server.stop().await;
}
