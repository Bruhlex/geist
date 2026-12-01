//! HAR (stage 7, task 3): a session written out as HAR 1.2 as browsers write it, and a HAR
//! read in as a new session of its own — byte for byte where the HAR is the proxy's own, by
//! what a browser's has where it is Chrome's, and never past the bounds set for it or
//! outside the directory it is given. Every host here is made up; every site is on
//! 127.0.0.1.

mod common;

use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::*;
use serde_json::{Value, json};
use geist_core::har::{self, ImportLimits};
use geist_core::session::{Session, SessionReader};

/// The keys HAR 1.2 has for an entry, a request and a response; any other must be a custom
/// field, which begins with `_`.
const ENTRY_KEYS: &[&str] = &["pageref", "startedDateTime", "time", "request", "response", "cache", "timings", "serverIPAddress", "connection", "comment"];
const REQUEST_KEYS: &[&str] = &["method", "url", "httpVersion", "cookies", "headers", "queryString", "postData", "headersSize", "bodySize", "comment"];
const RESPONSE_KEYS: &[&str] = &["status", "statusText", "httpVersion", "cookies", "headers", "content", "redirectURL", "headersSize", "bodySize", "comment"];

fn only_known_or_custom(object: &Value, known: &[&str], what: &str) {
    for key in object.as_object().unwrap_or_else(|| panic!("{what} is not an object: {object}")).keys() {
        assert!(known.contains(&key.as_str()) || key.starts_with('_'), "{what} has {key:?}, which is neither HAR 1.2 nor a custom field");
    }
}

fn pairs(list: &Value, what: &str) {
    for pair in list.as_array().unwrap_or_else(|| panic!("{what} is not a list")) {
        assert!(pair["name"].is_string() && pair["value"].is_string(), "{what}: {pair}");
    }
}

/// What HAR 1.2 requires of a log, as the spec and Chrome DevTools' importer check it.
fn validate(har: &Value) {
    let log = &har["log"];
    assert_eq!(log["version"], "1.2");
    assert_eq!(log["creator"]["name"], "Geist");
    assert!(log["creator"]["version"].is_string());
    assert!(log["pages"].is_array());
    for entry in log["entries"].as_array().unwrap() {
        only_known_or_custom(entry, ENTRY_KEYS, "an entry");
        let started = entry["startedDateTime"].as_str().unwrap();
        assert!(time::OffsetDateTime::parse(started, &time::format_description::well_known::Rfc3339).is_ok() && started.ends_with('Z') && started.len() == 24, "{started}");
        let timings = &entry["timings"];
        for phase in ["send", "wait", "receive"] {
            assert!(timings[phase].as_f64().unwrap() >= 0.0, "{phase}: {timings}");
        }
        for phase in ["blocked", "dns", "connect", "ssl"] {
            assert!(timings[phase].as_f64().unwrap() >= -1.0, "{phase}: {timings}");
        }
        let sum: f64 = ["blocked", "dns", "connect", "send", "wait", "receive"].iter().map(|phase| timings[*phase].as_f64().unwrap().max(0.0)).sum();
        assert!((entry["time"].as_f64().unwrap() - sum).abs() < 0.01, "time {} is not the sum of {timings}", entry["time"]);
        assert!(entry["cache"].is_object());
        let request = &entry["request"];
        only_known_or_custom(request, REQUEST_KEYS, "a request");
        assert!(request["method"].is_string() && request["url"].is_string() && request["httpVersion"].is_string());
        for list in ["headers", "queryString"] {
            pairs(&request[list], list);
        }
        pairs(&request["cookies"], "cookies");
        assert!(request["headersSize"].is_i64() && request["bodySize"].is_i64());
        if let Some(post) = request.get("postData") {
            assert!(post["mimeType"].is_string() && post["text"].is_string(), "{post}");
        }
        let response = &entry["response"];
        only_known_or_custom(response, RESPONSE_KEYS, "a response");
        assert!(response["status"].is_u64() && response["statusText"].is_string() && response["httpVersion"].is_string() && response["redirectURL"].is_string());
        pairs(&response["headers"], "headers");
        pairs(&response["cookies"], "cookies");
        let content = &response["content"];
        assert!(content["size"].is_i64() && content["mimeType"].is_string(), "{content}");
        if let Some(encoding) = content.get("encoding") {
            assert_eq!(encoding, "base64");
            BASE64.decode(content["text"].as_str().unwrap()).expect("content said to be base64 is not");
        }
        assert!(response["headersSize"].is_i64() && response["bodySize"].is_i64());
    }
}

/// A time of the record, as an instant (its offset is the machine's).
fn instant(text: &str) -> time::OffsetDateTime {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).unwrap()
}

/// The session's exchange `seq` as the round trip must keep it.
fn kept(reader: &SessionReader, seq: u64) -> (String, String, String, Vec<(String, Vec<u8>)>, u16, Vec<(String, Vec<u8>)>, Vec<u8>, Vec<u8>) {
    let raw = reader.raw(seq).unwrap();
    let body = |path: PathBuf| std::fs::read(path).unwrap_or_default();
    let lines = |headers: &[geist_core::http1::Header]| headers.iter().map(|h| (h.name.clone(), h.value.clone())).collect();
    (raw.method, raw.url, raw.proto, lines(&raw.req_headers), raw.status, lines(&raw.res_headers), body(reader.request_body_path(seq)), body(reader.response_body_path(seq)))
}

fn exported(reader: &SessionReader, seqs: Option<&[u64]>) -> Value {
    let mut out = Vec::new();
    har::export(reader, seqs, &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

/// Every file under `dir`, with its size.
fn tree(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut all = Vec::new();
    let mut walk = vec![dir.to_path_buf()];
    while let Some(at) = walk.pop() {
        for entry in std::fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk.push(path.clone());
            }
            all.push((path, meta.len()));
        }
    }
    all.sort();
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_exported_to_har_validates_and_round_trips() {
    let plain = origin_raw_h1();
    plain.respond_with(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: session=demo-0000; Path=/; HttpOnly; Secure; SameSite=Lax\r\nX-Zebra: 1\r\nContent-Length: 13\r\n\r\n<p>hello</p>\n".to_vec());
    let tls = origin_tls(&["h2"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone())).await;
    let auth = plain.authority();
    // HTTP/1: a GET with a query and cookies, a form POST, a GET whose answer is gzipped.
    let get = format!("GET {} HTTP/1.1\r\nHost: {auth}\r\nUser-Agent: demo/1.0\r\nCookie: a=1; b=two\r\nAccept: */*\r\nConnection: close\r\n\r\n", plain.url("/page?q=caf%C3%A9&n=1"));
    assert_eq!(raw_exchange(proxy.addr, "GET", get.as_bytes()).await.status, 200);
    let form = "user=demo&next=%2Faccount&note=a+b";
    let post = format!("POST {} HTTP/1.1\r\nHost: {auth}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", plain.url("/login"), form.len());
    assert_eq!(raw_exchange(proxy.addr, "POST", post.as_bytes()).await.status, 200);
    let mut gzipped = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzipped.write_all(br#"{"items":[1,2,3],"note":"packed"}"#).unwrap();
    let gzipped = gzipped.finish().unwrap();
    let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", gzipped.len()).into_bytes();
    answer.extend_from_slice(&gzipped);
    plain.respond_with(answer);
    assert_eq!(raw_exchange(proxy.addr, "GET", format!("GET {} HTTP/1.1\r\nHost: {auth}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n", plain.url("/data.json")).as_bytes()).await.status, 200);
    // HTTP/2 inside TLS: its pseudo-headers are part of the record.
    let tcp = connect_through(proxy.addr, &tls.authority()).await;
    let tls_client = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    let (send, connection) = h2::client::handshake(tls_client).await.unwrap();
    tokio::spawn(connection);
    let mut send = send.ready().await.unwrap();
    let request = http::Request::post(tls.url("/echo?x=1")).header("content-type", "text/plain").header("x-order", "2").body(()).unwrap();
    let (response, mut body) = send.send_request(request, false).unwrap();
    body.send_data(bytes::Bytes::from_static(b"over h2"), true).unwrap();
    assert_eq!(response.await.unwrap().status(), 200);
    let entries = proxy.entries(4).await;
    let reader = proxy.reader();
    geist_core::marks::update(&proxy.session_dir(), |marks| {
        let mark = marks.entries.entry(entries[0].seq).or_default();
        (mark.bookmark, mark.highlight) = (true, Some("green".into()));
    })
    .unwrap();

    let har = exported(&reader, None);
    validate(&har);
    let list = har["log"]["entries"].as_array().unwrap();
    assert_eq!(list.len(), 4);
    let first = &list[0];
    // The request as recorded: headers in their order, the query and cookies taken apart.
    assert_eq!(first["request"]["httpVersion"], "http/1.1");
    let names: Vec<&str> = first["request"]["headers"].as_array().unwrap().iter().map(|h| h["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["Host", "User-Agent", "Cookie", "Accept", "Connection"]);
    assert_eq!(first["request"]["queryString"], json!([{"name": "q", "value": "café"}, {"name": "n", "value": "1"}]));
    assert_eq!(first["request"]["cookies"].as_array().unwrap().iter().map(|c| (c["name"].as_str().unwrap(), c["value"].as_str().unwrap())).collect::<Vec<_>>(), [("a", "1"), ("b", "two")]);
    assert!(first["request"]["headersSize"].as_i64().unwrap() > 0, "the head's bytes are on record for HTTP/1");
    let cookie = &first["response"]["cookies"][0];
    assert_eq!((cookie["name"].as_str(), cookie["value"].as_str(), cookie["path"].as_str(), cookie["httpOnly"].as_bool(), cookie["secure"].as_bool(), cookie["sameSite"].as_str()), (Some("session"), Some("demo-0000"), Some("/"), Some(true), Some(true), Some("Lax")));
    assert_eq!((first["response"]["status"].as_u64(), first["response"]["statusText"].as_str()), (Some(200), Some("OK")));
    assert_eq!(first["response"]["content"], json!({"size": 13, "mimeType": "text/html; charset=utf-8", "text": "<p>hello</p>\n"}));
    assert_eq!(first["serverIPAddress"], "127.0.0.1");
    assert_eq!(first["connection"], entries[0].json["conn"].to_string());
    // What only the proxy knows is under `_geist`.
    let ours = &first["_geist"];
    assert_eq!((ours["seq"].as_u64(), ours["outcome"].as_str()), (Some(entries[0].seq), Some("complete")));
    assert_eq!(ours["marks"], json!({"bookmark": true, "highlight": "green", "strike": false}));
    assert!(ours["connection"]["id"].is_u64() && ours["identity"].is_null(), "{ours}");
    // A form as text and as its fields; a gzipped answer decoded, and how much it shrank.
    let post = &list[1]["request"]["postData"];
    assert_eq!((post["mimeType"].as_str(), post["text"].as_str()), (Some("application/x-www-form-urlencoded"), Some(form)));
    assert_eq!(post["params"], json!([{"name": "user", "value": "demo"}, {"name": "next", "value": "/account"}, {"name": "note", "value": "a b"}]));
    let content = &list[2]["response"]["content"];
    assert_eq!(content["text"], r#"{"items":[1,2,3],"note":"packed"}"#);
    assert_eq!((content["size"].as_i64(), list[2]["response"]["bodySize"].as_i64()), (Some(33), Some(gzipped.len() as i64)));
    assert_eq!(content["compression"].as_i64(), Some(33 - gzipped.len() as i64));
    // HTTP/2 as browsers write it: the pseudo-headers first, no status text.
    let h2 = &list[3];
    assert_eq!((h2["request"]["httpVersion"].as_str(), h2["response"]["statusText"].as_str()), (Some("http/2.0"), Some("")));
    assert_eq!(h2["request"]["headers"][0]["name"], ":method");
    // A list of exchanges, by number: those alone.
    let some = exported(&reader, Some(&[entries[1].seq, entries[3].seq]));
    assert_eq!(some["log"]["entries"].as_array().unwrap().iter().map(|e| e["_geist"]["seq"].as_u64().unwrap()).collect::<Vec<_>>(), [entries[1].seq, entries[3].seq]);
    let mut out = Vec::new();
    assert!(har::export(&reader, Some(&[999]), &mut out).is_err(), "a number the session does not have");

    // Read back in: a new session, the same requests and responses, bodies byte for byte
    // (the gzipped one as it came over the wire, not as it was shown).
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("session.har");
    std::fs::write(&file, serde_json::to_vec(&har).unwrap()).unwrap();
    let dir = tmp.path().join("imported");
    let imported = har::import(&file, &dir, &ImportLimits::default()).unwrap();
    assert_eq!((imported.entries, imported.skipped.len()), (4, 0), "{:?}", imported.skipped);
    let back = Session::open(&dir).unwrap();
    let back_entries = back.entries().unwrap();
    assert_eq!(back_entries.len(), 4);
    for (one, other) in entries.iter().zip(&back_entries) {
        assert_eq!(kept(&back, other.seq), kept(&reader, one.seq), "exchange {} came back otherwise", one.seq);
        assert_eq!(other.json["client"], "imported");
        let raw = back.raw(other.seq).unwrap();
        assert!(raw.notes.iter().any(|n| n.starts_with("imported from a HAR file written by Geist")), "{:?}", raw.notes);
        // When it began, to the millisecond, and where it went.
        let was = reader.raw(one.seq).unwrap();
        assert_eq!((instant(&raw.start), raw.remote_addr.clone()), (instant(&was.start), was.remote_addr));
    }
    // The marks came along; the session says it was imported.
    assert!(geist_core::marks::load(&dir).entries.get(&back_entries[0].seq).is_some_and(|mark| mark.bookmark && mark.highlight.as_deref() == Some("green")));
    let said: Value = serde_json::from_slice(&std::fs::read(dir.join(har::IMPORTED_FILE)).unwrap()).unwrap();
    assert_eq!((said["creator"]["name"].as_str(), said["entries"].as_u64()), (Some("Geist"), Some(4)));
    // And it exports again as it was (but for what says it was imported).
    let again = exported(&back, None);
    validate(&again);
    for (one, other) in list.iter().zip(again["log"]["entries"].as_array().unwrap()) {
        // (The bytes of an HTTP/1 head are not in a HAR: an imported one's size is unknown.)
        let without_size = |request: &Value| {
            let mut request = request.clone();
            request.as_object_mut().unwrap().remove("headersSize");
            request
        };
        assert_eq!((without_size(&one["request"]), &one["response"]["content"], &one["timings"]), (without_size(&other["request"]), &other["response"]["content"], &other["timings"]));
        assert_eq!(one["startedDateTime"], other["startedDateTime"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_bodies_are_base64() {
    let plain = origin_raw_h1();
    let picture: Vec<u8> = (0..=255u8).chain([0x89, b'P', b'N', b'G', 0, 0, 0xff]).collect();
    let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n", picture.len()).into_bytes();
    answer.extend_from_slice(&picture);
    plain.respond_with(answer);
    let proxy = start_proxy(|_| {}).await;
    let upload = [0u8, 159, 146, 150, 0xff, b'\n', 1, 2];
    let mut post = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", plain.url("/upload"), plain.authority(), upload.len()).into_bytes();
    post.extend_from_slice(&upload);
    assert_eq!(raw_exchange(proxy.addr, "POST", &post).await.status, 200);
    plain.respond_with(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nplain\n".to_vec());
    let text = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntext", plain.url("/text"), plain.authority());
    assert_eq!(raw_exchange(proxy.addr, "POST", text.as_bytes()).await.status, 200);
    proxy.entries(2).await;

    let har = exported(&proxy.reader(), None);
    validate(&har);
    let entries = har["log"]["entries"].as_array().unwrap();
    // The response as browsers write a binary one: base64, said so.
    let content = &entries[0]["response"]["content"];
    assert_eq!((content["encoding"].as_str(), content["mimeType"].as_str(), content["size"].as_i64()), (Some("base64"), Some("image/png"), Some(picture.len() as i64)));
    assert_eq!(BASE64.decode(content["text"].as_str().unwrap()).unwrap(), picture);
    // A request body has no `encoding` in HAR 1.2: a binary one is base64 and says so in a
    // field of its own.
    let posted = &entries[0]["request"]["postData"];
    assert_eq!((posted["mimeType"].as_str(), posted["_encoding"].as_str()), (Some("application/octet-stream"), Some("base64")));
    assert_eq!(BASE64.decode(posted["text"].as_str().unwrap()).unwrap(), upload);
    // Text stays text, with no encoding at all.
    assert_eq!(entries[1]["response"]["content"], json!({"size": 6, "mimeType": "text/plain", "text": "plain\n"}));
    assert_eq!(entries[1]["request"]["postData"], json!({"mimeType": "text/plain", "text": "text"}));
    // And both come back as the bytes they were.
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("binary.har");
    std::fs::write(&file, serde_json::to_vec(&har).unwrap()).unwrap();
    let dir = tmp.path().join("back");
    har::import(&file, &dir, &ImportLimits::default()).unwrap();
    let back = Session::open(&dir).unwrap();
    let seq = back.entries().unwrap()[0].seq;
    assert_eq!((std::fs::read(back.request_body_path(seq)).unwrap(), std::fs::read(back.response_body_path(seq)).unwrap()), (upload.to_vec(), picture));
}

/// A HAR as Chrome DevTools saves one ("Save all as HAR with content"), written by hand:
/// made-up hosts and documentation addresses, no site's data.
const CHROME_HAR: &str = r#"{
  "log": {
    "version": "1.2",
    "creator": {"name": "WebInspector", "version": "537.36"},
    "pages": [{"startedDateTime": "2026-11-30T09:15:02.101Z", "id": "page_1", "title": "https://shop.example/", "pageTimings": {"onContentLoad": 412.5, "onLoad": 980.2}}],
    "entries": [
      {
        "_initiator": {"type": "other"},
        "_priority": "VeryHigh",
        "_resourceType": "document",
        "cache": {},
        "connection": "443",
        "pageref": "page_1",
        "request": {
          "method": "GET",
          "url": "https://shop.example/catalog?page=2&sort=price#top",
          "httpVersion": "http/2.0",
          "headers": [
            {"name": ":authority", "value": "shop.example"},
            {"name": ":method", "value": "GET"},
            {"name": ":path", "value": "/catalog?page=2&sort=price"},
            {"name": ":scheme", "value": "https"},
            {"name": "accept", "value": "text/html"},
            {"name": "cookie", "value": "cart=c-1"},
            {"name": "user-agent", "value": "Mozilla/5.0 (demo)"}
          ],
          "queryString": [{"name": "page", "value": "2"}, {"name": "sort", "value": "price"}],
          "cookies": [{"name": "cart", "value": "c-1", "path": "/", "domain": "shop.example", "expires": null, "httpOnly": false, "secure": true}],
          "headersSize": -1,
          "bodySize": 0
        },
        "response": {
          "status": 200,
          "statusText": "",
          "httpVersion": "http/2.0",
          "headers": [
            {"name": "content-type", "value": "text/html; charset=utf-8"},
            {"name": "content-encoding", "value": "br"},
            {"name": "set-cookie", "value": "seen=1; Path=/; Secure"}
          ],
          "cookies": [{"name": "seen", "value": "1", "path": "/", "domain": "shop.example", "expires": null, "httpOnly": false, "secure": true}],
          "content": {"size": 26, "mimeType": "text/html", "compression": 4, "text": "<h1>Catalog, page 2</h1>\n\n"},
          "redirectURL": "",
          "headersSize": -1,
          "bodySize": 22,
          "_transferSize": 160,
          "_error": null,
          "_fetchedViaServiceWorker": false
        },
        "serverIPAddress": "192.0.2.10",
        "startedDateTime": "2026-11-30T09:15:02.101Z",
        "time": 88.734,
        "timings": {"blocked": 3.1, "dns": -1, "ssl": -1, "connect": -1, "send": 0.2, "wait": 80.0, "receive": 5.434, "_blocked_queueing": 1.2}
      },
      {
        "_initiator": {"type": "parser", "url": "https://shop.example/catalog?page=2&sort=price", "lineNumber": 12},
        "_priority": "High",
        "_resourceType": "fetch",
        "cache": {},
        "connection": "443",
        "pageref": "page_1",
        "request": {
          "method": "POST",
          "url": "https://api.shop.example/v1/cart",
          "httpVersion": "http/2.0",
          "headers": [
            {"name": ":authority", "value": "api.shop.example"},
            {"name": ":method", "value": "POST"},
            {"name": ":path", "value": "/v1/cart"},
            {"name": ":scheme", "value": "https"},
            {"name": "content-type", "value": "application/x-www-form-urlencoded"}
          ],
          "queryString": [],
          "cookies": [],
          "headersSize": -1,
          "bodySize": 17,
          "postData": {"mimeType": "application/x-www-form-urlencoded", "text": "item=l1&quantity=2", "params": [{"name": "item", "value": "l1"}, {"name": "quantity", "value": "2"}]}
        },
        "response": {
          "status": 201,
          "statusText": "",
          "httpVersion": "http/2.0",
          "headers": [{"name": "content-type", "value": "image/gif"}],
          "cookies": [],
          "content": {"size": 6, "mimeType": "image/gif", "text": "R0lGODlh", "encoding": "base64"},
          "redirectURL": "",
          "headersSize": -1,
          "bodySize": 6,
          "_transferSize": 90,
          "_error": null
        },
        "serverIPAddress": "2001:db8::10",
        "startedDateTime": "2026-11-30T09:15:02.350Z",
        "time": 41.5,
        "timings": {"blocked": -1, "dns": -1, "ssl": -1, "connect": -1, "send": 0.5, "wait": 40.0, "receive": 1.0}
      },
      {
        "cache": {},
        "request": {"method": "GET", "url": "https://gone.shop.example/x", "httpVersion": "", "headers": [], "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
        "response": {"status": 0, "statusText": "", "httpVersion": "", "headers": [], "cookies": [], "content": {"size": 0, "mimeType": "x-unknown"}, "redirectURL": "", "headersSize": -1, "bodySize": -1, "_error": "net::ERR_NAME_NOT_RESOLVED"},
        "startedDateTime": "2026-11-30T09:15:03.000Z",
        "time": 12,
        "timings": {"blocked": 12, "dns": -1, "ssl": -1, "connect": -1, "send": 0, "wait": 0, "receive": 0}
      }
    ]
  }
}"#;

#[test]
fn a_har_from_chrome_devtools_imports() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("shop.har");
    std::fs::write(&file, CHROME_HAR).unwrap();
    let dir = tmp.path().join("chrome");
    let imported = har::import(&file, &dir, &ImportLimits::default()).unwrap();
    assert_eq!((imported.entries, imported.skipped.len()), (3, 0));
    let reader = Session::open(&dir).unwrap();
    let entries = reader.entries().unwrap();
    assert_eq!(entries.len(), 3);

    // The page: HTTP/2, its fields as Chrome had them, the pseudo-headers among them, in order.
    let raw = reader.raw(entries[0].seq).unwrap();
    assert_eq!((raw.method.as_str(), raw.url.as_str(), raw.proto.as_str(), raw.status, raw.client.as_str()), ("GET", "https://shop.example/catalog?page=2&sort=price", "HTTP/2.0", 200, "imported"));
    assert_eq!(raw.req_headers.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(), [":authority", ":method", ":path", ":scheme", "accept", "cookie", "user-agent"]);
    assert_eq!(raw.remote_addr.as_deref(), Some("192.0.2.10:443"));
    assert_eq!(instant(&raw.start), time::macros::datetime!(2026-11-30 09:15:02.101 UTC));
    // Its timings as the HAR has them; what it says is unknown stays unknown.
    assert_eq!((raw.timings.blocked, raw.timings.dns, raw.timings.send, raw.timings.wait, raw.timings.receive), (Some(3.1), None, Some(0.2), Some(80.0), Some(5.434)));
    // Chrome saved the body decoded: the body is what it saved, and the record says why
    // it is not what `content-encoding` says.
    assert_eq!(std::fs::read(reader.response_body_path(entries[0].seq)).unwrap(), b"<h1>Catalog, page 2</h1>\n\n");
    assert!(raw.notes.iter().any(|n| n.starts_with("imported from a HAR file written by WebInspector 537.36")), "{:?}", raw.notes);
    assert!(raw.notes.iter().any(|n| n.contains("content-encoding br") && n.contains("decoded")), "{:?}", raw.notes);
    assert_eq!(raw.outcome, "complete");

    // A form POST: its body is the text; a binary answer, its base64 undone.
    let seq = entries[1].seq;
    assert_eq!(std::fs::read(reader.request_body_path(seq)).unwrap(), b"item=l1&quantity=2");
    assert_eq!(std::fs::read(reader.response_body_path(seq)).unwrap(), BASE64.decode("R0lGODlh").unwrap());
    assert_eq!(reader.raw(seq).unwrap().remote_addr.as_deref(), Some("[2001:db8::10]:443"));
    // A request that got no answer: failed, with Chrome's reason.
    let failed = reader.raw(entries[2].seq).unwrap();
    assert_eq!((failed.status, failed.outcome.as_str(), failed.error.as_deref()), (0, "failed", Some("net::ERR_NAME_NOT_RESOLVED")));
    // No connection records: a HAR has none.
    assert!(reader.connections().unwrap().is_empty());
    // It reads as any session does, the text of an exchange included.
    assert!(reader.detail(entries[0].seq).unwrap().contains("shop.example/catalog"));
}

#[test]
fn a_har_file_is_read_with_bounds_and_never_writes_outside_its_session() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let limits = ImportLimits { max_file: 64 * 1024, max_body: 1024, max_entries: 10 };
    let write = |name: &str, text: &[u8]| {
        let file = root.join("in").join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, text).unwrap();
        file
    };
    let entry = |url: &str, body_b64: &str| json!({
        "startedDateTime": "2026-11-30T09:15:02.101Z", "time": 1, "cache": {},
        "request": {"method": "GET", "url": url, "httpVersion": "http/1.1", "headers": [], "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "http/1.1", "headers": [], "cookies": [], "content": {"size": 1, "mimeType": "application/octet-stream", "text": body_b64, "encoding": "base64"}, "redirectURL": "", "headersSize": -1, "bodySize": 1},
        "timings": {"send": 0, "wait": 1, "receive": 0}
    });
    let har = |entries: Vec<Value>| serde_json::to_vec(&json!({"log": {"version": "1.2", "creator": {"name": "x", "version": "1"}, "entries": entries}})).unwrap();
    let before = tree(root);

    // A file larger than the bound is not read at all, and nothing is made.
    let big = write("big.har", &vec![b' '; 65 * 1024]);
    let error = har::import(&big, &root.join("out-big"), &limits).unwrap_err().to_string();
    assert!(error.contains("65536") && error.contains("big.har"), "{error}");
    assert!(!root.join("out-big").exists());
    // More entries than the bound: refused whole.
    let many = write("many.har", &har((0..11).map(|n| entry(&format!("http://a.test/{n}"), "AA==")).collect()));
    assert!(har::import(&many, &root.join("out-many"), &limits).unwrap_err().to_string().contains("10"));
    assert!(!root.join("out-many").exists());
    // Nesting that would take a parser deep: refused, not followed.
    let deep = write("deep.har", format!("{}{}", "[".repeat(5000), "]".repeat(5000)).as_bytes());
    assert!(har::import(&deep, &root.join("out-deep"), &limits).is_err());
    // Not a HAR: refused.
    let other = write("other.har", br#"{"log": {"entries": "none"}}"#);
    assert!(har::import(&other, &root.join("out-other"), &limits).is_err());
    assert!(!root.join("out-other").exists());

    // A body larger than the bound is left out and said to be; names in the file that
    // look like paths are only names; a field of the proxy's own that names files is not
    // read as one.
    let hostile = entry("http://../../../escape.test/../../x", &BASE64.encode(vec![7u8; 2048]));
    let mut ours = entry("http://a.test/ours", "AA==");
    ours["_geist"] = json!({"seq": "../../../../tmp/evil", "file": "/tmp/evil", "raw": "../../evil.json", "marks": {"bookmark": true}, "notes": ["a note"]});
    let mut named = entry("http://a.test/named", "AA==");
    named["request"]["headers"] = json!([{"name": "x-path", "value": "../../../../etc/passwd"}]);
    let file = write("hostile.har", &har(vec![hostile, ours, named]));
    let dir = root.join("out").join("session");
    let imported = har::import(&file, &dir, &limits).unwrap();
    assert_eq!(imported.entries, 3);
    let reader = Session::open(&dir).unwrap();
    let entries = reader.entries().unwrap();
    let raw = reader.raw(entries[0].seq).unwrap();
    assert!(!reader.response_body_path(entries[0].seq).exists(), "a body over the bound was written");
    assert!(raw.notes.iter().any(|n| n.contains("2048") && n.contains("1024")), "{:?}", raw.notes);
    // Everything that was written is in the new session's directory: nothing beside it,
    // nothing above it, nothing where the file pointed.
    let after = tree(root);
    let new: Vec<&PathBuf> = after.iter().map(|(path, _)| path).filter(|path| !before.iter().any(|(old, _)| old == *path)).collect();
    for path in &new {
        assert!(path.starts_with(&dir) || path.starts_with(root.join("in")) || **path == root.join("out"), "{} was written outside the session", path.display());
    }
    assert!(!Path::new("/tmp/evil").exists() && !root.join("evil.json").exists());
    // A directory that holds something is not written into.
    let error = har::import(&file, &root.join("in"), &limits).unwrap_err().to_string();
    assert!(error.contains("not empty"), "{error}");
}

/// The most memory a process has taken at once so far, in bytes.
fn max_rss() -> u64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) }, 0);
    let most = unsafe { usage.assume_init() }.ru_maxrss as u64;
    // Bytes on macOS, kilobytes elsewhere.
    if cfg!(target_os = "macos") { most } else { most * 1024 }
}

/// A large HAR file is read as it is parsed, an entry at a time, and what the import does
/// not use is passed over without being kept: the most memory the import takes is a small
/// part of the file's size, not a multiple of it. 64 MB of entries full of small objects
/// in fields nobody reads; measured in a process of its own (this test binary, run again
/// for this test alone), whose largest size is what the import made it.
#[test]
fn a_large_har_is_read_in_bounded_memory() {
    const CHILD: &str = "GEIST_HAR_MEMORY_FILE";
    if let Some(file) = std::env::var_os(CHILD) {
        let file = PathBuf::from(file);
        let imported = har::import(&file, &file.with_extension("session"), &ImportLimits::default()).unwrap();
        println!("\nimported={} skipped={} maxrss={}", imported.entries, imported.skipped.len(), max_rss());
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("large.har");
    {
        let mut out = std::io::BufWriter::new(std::fs::File::create(&file).unwrap());
        // Objects of the kind that cost a parser into a tree of values most: small, many.
        let junk = |n: usize| (0..n).map(|i| format!("{{\"a\":{i},\"b\":[true,null],\"c\":\"x\"}}")).collect::<Vec<_>>().join(",");
        let (small, large) = (junk(20), junk(2000));
        write!(out, "{{\"log\":{{\"version\":\"1.2\",\"creator\":{{\"name\":\"x\",\"version\":\"1\"}},\"_before\":[{small}],\"entries\":[").unwrap();
        for n in 0..1000 {
            if n > 0 {
                out.write_all(b",").unwrap();
            }
            write!(
                out,
                "{{\"startedDateTime\":\"2026-11-30T09:15:02.101Z\",\"time\":1,\
                 \"request\":{{\"method\":\"GET\",\"url\":\"http://a.test/{n}\",\"httpVersion\":\"http/1.1\",\"headers\":[{{\"name\":\"x\",\"value\":\"y\",\"_z\":[{small}]}}],\"_extra\":[{small}]}},\
                 \"response\":{{\"status\":200,\"httpVersion\":\"http/1.1\",\"headers\":[],\"content\":{{\"size\":2,\"mimeType\":\"text/plain\",\"text\":\"ok\",\"_extra\":[{small}]}},\"_extra\":[{small}]}},\
                 \"timings\":{{\"send\":0,\"wait\":1,\"receive\":0,\"_extra\":[{small}]}},\"_geist\":{{\"notes\":[\"a note\"],\"_extra\":[{small}]}},\"_junk\":[{large}]}}"
            )
            .unwrap();
        }
        write!(out, "],\"_after\":[{small}]}}}}").unwrap();
    }
    let size = std::fs::metadata(&file).unwrap().len();
    assert!(size > 60 << 20, "{size}");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_large_har_is_read_in_bounded_memory", "--nocapture", "--test-threads=1"])
        .env(CHILD, &file)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&child.stdout).into_owned() + &String::from_utf8_lossy(&child.stderr);
    assert!(child.status.success(), "the import failed: {said}");
    let line = said.lines().find_map(|line| line.find("imported=").map(|at| &line[at..])).unwrap_or_else(|| panic!("the child said nothing of it: {said}"));
    let field = |name: &str| line.split(' ').find_map(|part| part.strip_prefix(&format!("{name}="))).unwrap().parse::<u64>().unwrap();
    assert_eq!((field("imported"), field("skipped")), (1000, 0), "{line}");
    let most = field("maxrss");
    eprintln!("importing a HAR of {} MB took {} MB of memory at most", size >> 20, most >> 20);
    assert!(most < 200 << 20, "importing a HAR of {} MB took {} MB of memory at most", size >> 20, most >> 20);
}

/// Times out of range in a HAR file — a start in the last second of the year 9999,
/// durations of 10^300 or 10^15 milliseconds — are no reason to fail: the entry is
/// imported with what can be taken, and an import never leaves a half-made session.
#[test]
fn times_out_of_range_are_taken_and_never_leave_half_a_session() {
    let tmp = tempfile::tempdir().unwrap();
    let base = json!({
        "startedDateTime": "2026-11-30T09:15:02.101Z", "time": 1,
        "request": {"method": "GET", "url": "http://a.test/", "httpVersion": "http/1.1", "headers": []},
        "response": {"status": 200, "httpVersion": "http/1.1", "headers": [], "content": {"size": 2, "mimeType": "text/plain", "text": "ok"}},
        "timings": {"send": 0, "wait": 1, "receive": 0}
    });
    let cases: [(&str, &[&str], Value); 4] = [
        ("start in 9999", &["startedDateTime"], json!("9999-12-31T23:59:59Z")),
        ("time 1e300", &["time"], json!(1e300)),
        ("wait 1e300", &["timings", "wait"], json!(1e300)),
        ("wait 1e15", &["timings", "wait"], json!(1e15)),
    ];
    let mut wrong = Vec::new();
    for (n, (name, at, value)) in cases.into_iter().enumerate() {
        let mut entry = base.clone();
        let (last, path) = at.split_last().unwrap();
        let mut place = &mut entry;
        for key in path {
            place = &mut place[*key];
        }
        place[*last] = value;
        let file = tmp.path().join(format!("{n}.har"));
        std::fs::write(&file, serde_json::to_vec(&json!({"log": {"version": "1.2", "creator": {"name": "x", "version": "1"}, "entries": [entry]}})).unwrap()).unwrap();
        let dir = tmp.path().join(format!("{n}"));
        match std::panic::catch_unwind(|| har::import(&file, &dir, &ImportLimits::default())) {
            Err(_) => wrong.push(format!("{name}: the import panicked{}", if dir.exists() { ", and left a half-made session behind" } else { "" })),
            Ok(Err(e)) if dir.exists() => wrong.push(format!("{name}: failed ({e}) and left a half-made session behind")),
            Ok(Err(_)) => {}
            Ok(Ok(imported)) => {
                if imported.entries != 1 {
                    wrong.push(format!("{name}: {} entries imported, {:?} skipped", imported.entries, imported.skipped));
                    continue;
                }
                let reader = Session::open(&dir).unwrap();
                let raw = reader.raw(reader.entries().unwrap()[0].seq).unwrap();
                let year = instant(&raw.start).year();
                if !(1970..9999).contains(&year) {
                    wrong.push(format!("{name}: recorded as begun {}", raw.start));
                }
                let end = raw.end.as_deref().map(instant).map(|end| end.year());
                if !end.is_some_and(|year| (1970..9999).contains(&year)) {
                    wrong.push(format!("{name}: recorded as ended {:?}", raw.end));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Exporting exchanges named by number looks each number up once: naming every exchange
/// of a long session (in reverse, each the last a search would find) takes about as long
/// as reading its index, not a search of the index per number.
#[test]
fn naming_the_exchanges_of_a_long_session_does_not_search_it_for_each() {
    use std::time::{Duration, Instant};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("long");
    std::fs::create_dir_all(&dir).unwrap();
    const N: u64 = 60_000;
    let mut index = String::new();
    for seq in 1..=N {
        index.push_str(&format!("{{\"seq\":{seq},\"t\":\"2026-12-01T10:00:00.000+01:00\",\"kind\":\"http\",\"client\":\"c\",\"host\":\"h\",\"method\":\"GET\",\"url\":\"http://h/\",\"status\":200}}\n"));
    }
    std::fs::write(dir.join("index.jsonl"), index).unwrap();
    let reader = Session::open(&dir).unwrap();
    let began = Instant::now();
    assert_eq!(reader.entries().unwrap().len(), N as usize);
    let read = began.elapsed();
    // The last number is one the session does not have: refused before anything is
    // written, once every number before it was looked up.
    let mut seqs: Vec<u64> = (1..=N).rev().collect();
    seqs.push(N + 1);
    let began = Instant::now();
    let error = har::export(&reader, Some(&seqs), &mut Vec::new()).unwrap_err().to_string();
    let took = began.elapsed();
    assert!(error.contains(&format!("no exchange {}", N + 1)), "{error}");
    assert!(took < read * 3 + Duration::from_secs(1), "naming {N} exchanges took {took:?}; reading the index takes {read:?}");
}
