//! HTTP/2 from the client through the proxy to an HTTP/2 site.

mod common;

use std::time::Duration;

use bytes::Bytes;

use common::{connect_through, origin_tls, proxied_client, start_proxy, tls_connect};

fn proxy_url(proxy: &common::TestProxy) -> String {
    format!("http://{}", proxy.addr)
}

async fn trusting(origin: &common::TlsOrigin) -> common::TestProxy {
    start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await
}

/// One HTTP/2 connection through the proxy, made by hand so that it is certainly one.
async fn h2_connection(proxy: &common::TestProxy, origin: &common::TlsOrigin) -> h2::client::SendRequest<Bytes> {
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    send
}

fn get(origin: &common::TlsOrigin, path: &str) -> http::Request<()> {
    http::Request::builder().method("GET").uri(origin.url(path)).header("x-one", "1").body(()).unwrap()
}

async fn body_of(response: http::Response<h2::RecvStream>) -> Vec<u8> {
    let mut recv = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.unwrap();
        let _ = recv.flow_control().release_capacity(chunk.len());
        body.extend_from_slice(&chunk);
    }
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_request_is_forwarded_as_h2_and_recorded() {
    let origin = origin_tls(&["h2", "http/1.1"]);
    let proxy = trusting(&origin).await;
    let client = proxied_client(&proxy_url(&proxy), &proxy.ca_pem(), true);
    let res = client.get(origin.url("/two?x=1")).header("X-Test", "1").send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.version(), wreq::Version::HTTP_2);
    assert_eq!(res.bytes().await.unwrap(), &b"ok"[..]);

    let seen = origin.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].version.as_str(), seen[0].target.as_str()), ("HTTP/2.0", "/two?x=1"));
    assert_eq!(seen[0].header("x-test"), Some(&b"1"[..]));

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["proto"], "HTTP/2.0", "{line}");
    assert_eq!(line["url"], origin.url("/two?x=1").as_str());
    assert_eq!((line["status"].as_u64(), line["method"].as_str(), line["res_bytes"].as_u64()), (Some(200), Some("GET"), Some(2)));
}

/// One HTTP/2 frame as it goes on the wire.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A header block of literals without indexing: on the wire in exactly this order.
fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        assert!(name.len() < 127 && value.len() < 127);
        out.push(0x00);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
    }
    out
}

/// Reads frames until `stream` has ended; returns them as `(type, flags, stream, payload)`.
async fn frames_until_end<IO: tokio::io::AsyncRead + Unpin>(io: &mut IO, stream: u32) -> Vec<(u8, u8, u32, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut frames = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut head = [0u8; 9];
            io.read_exact(&mut head).await.expect("the proxy closed the connection");
            let mut payload = vec![0u8; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
            io.read_exact(&mut payload).await.unwrap();
            let on = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
            frames.push((head[3], head[4], on, payload));
            // DATA or HEADERS with END_STREAM, or RST_STREAM.
            if on == stream && ((head[3] <= 1 && head[4] & 1 != 0) || head[3] == 3) {
                return;
            }
        }
    })
    .await
    .expect("the stream did not end in 10 s");
    frames
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_request_headers_keep_the_clients_order() {
    use tokio::io::AsyncWriteExt;
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let mut tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();

    // The frames are written here, so the order is this test's and no library's: Chrome's
    // order of pseudo-headers, a name twice and apart, a name that sorts first, last.
    let authority = origin.authority();
    let sent = [
        (":method", "GET"),
        (":authority", authority.as_str()),
        (":scheme", "https"),
        (":path", "/n?x=1"),
        ("x-b", "2"),
        ("user-agent", "raw/1"),
        ("x-a", "1"),
        ("x-b", "3"),
        ("accept", "*/*"),
    ];
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    bytes.extend_from_slice(&frame(4, 0, 0, &[]));
    // HEADERS with END_STREAM and END_HEADERS.
    bytes.extend_from_slice(&frame(1, 0x5, 1, &block(&sent)));
    tls.write_all(&bytes).await.unwrap();
    let frames = frames_until_end(&mut tls, 1).await;
    let head = frames.iter().find(|f| f.0 == 1 && f.2 == 1).expect("no response HEADERS");
    assert!(head.3.windows(11).any(|w| w == b":status\x03200"), "{:?}", String::from_utf8_lossy(&head.3));
    let body: Vec<u8> = frames.iter().filter(|f| f.0 == 0 && f.2 == 1).flat_map(|f| f.3.clone()).collect();
    assert_eq!(body, b"ok");

    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert!(!raw.req_headers_normalised);
    let recorded: Vec<(&str, &str)> = raw.req_headers.iter().map(|h| (h.name.as_str(), std::str::from_utf8(&h.value).unwrap())).collect();
    assert_eq!(recorded, sent);
    assert_eq!(raw.url, origin.url("/n?x=1"));

    let text = proxy.reader().detail(1).unwrap();
    let lines: Vec<String> = sent.iter().map(|(name, value)| format!("{name}: {value}")).collect();
    let expected = format!(">>> REQUEST (as the client sent it)\nGET {}\n{}\n", origin.url("/n?x=1"), lines.join("\n"));
    assert!(text.contains(&expected), "no\n{expected}\nin\n{text}");
    assert!(!text.contains("normalised"), "{text}");

    // The site gets the fields in that order, without the pseudo-headers. (The second
    // `x-b` leaves with the first: the upstream client keys by name, and the record says so.)
    let seen = origin.seen();
    let names: Vec<&str> = seen[0].headers.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["x-b", "x-b", "user-agent", "x-a", "accept"]);
    assert!(raw.notes.iter().any(|n| n.contains("upstream header order differs") && n.contains("x-b")), "{:?}", raw.notes);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_streams_do_not_block_each_other() {
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let mut send = h2_connection(&proxy, &origin).await;
    // The site answers the first only when the test lets it: after the second has ended.
    let (slow, _) = send.send_request(get(&origin, "/held"), true).unwrap();
    let (fast, _) = send.send_request(get(&origin, "/fast"), true).unwrap();
    tokio::pin!(slow);
    let fast = tokio::select! {
        fast = fast => fast.unwrap(),
        _ = &mut slow => panic!("the slow request finished first: the fast one waited for it"),
    };
    assert_eq!(fast.status(), 200);
    assert_eq!(body_of(fast).await, b"ok");
    // Its line is in the index (the first request's is not: it has not ended).
    proxy.entries(1).await;
    origin.release();
    let slow = tokio::time::timeout(Duration::from_secs(10), slow).await.unwrap().unwrap();
    assert_eq!(body_of(slow).await, b"ok");

    // Two lines, in the order they finished: the second stream first.
    proxy.entries(2).await;
    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    let urls: Vec<String> = index
        .lines()
        .filter(|l| l.contains("\"kind\":\"http\""))
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["url"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(urls, [origin.url("/fast"), origin.url("/held")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_post_body_reaches_origin_exactly() {
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let body = common::noise(2 * 1024 * 1024);
    let client = proxied_client(&proxy_url(&proxy), &proxy.ca_pem(), true);
    let res = client.post(origin.url("/upload")).body(body.clone()).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.bytes().await.unwrap(), &b"ok"[..]);

    let seen = origin.seen();
    assert_eq!(seen[0].version, "HTTP/2.0");
    assert!(seen[0].body == body, "the origin received {} bytes, not the 2 MB sent", seen[0].body.len());
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["req_bytes"], body.len());
    assert!(std::fs::read(proxy.reader().request_body_path(1)).unwrap() == body, "raw/000001.req differs from what was sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_large_response_body_reaches_client_exactly() {
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let body = common::noise(3 * 1024 * 1024 + 17);
    let client = proxied_client(&proxy_url(&proxy), &proxy.ca_pem(), true);
    let res = client.post(origin.url("/echo")).body(body.clone()).send().await.unwrap();
    let got = res.bytes().await.unwrap();
    assert!(got == body, "the client received {} bytes", got.len());
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["res_bytes"], body.len());
    assert!(entries[0].json.get("incomplete").is_none() && entries[0].json.get("err").is_none(), "{}", entries[0].line);
    assert!(std::fs::read(proxy.reader().response_body_path(1)).unwrap() == body);
}

#[tokio::test(flavor = "multi_thread")]
async fn stream_reset_by_client_is_recorded_incomplete() {
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let mut send = h2_connection(&proxy, &origin).await;
    // The site never answers `/hang`.
    let (response, mut stream) = send.send_request(get(&origin, "/hang"), false).unwrap();
    stream.send_data(Bytes::from_static(b"part of a body"), false).unwrap();
    // Wait until the request is on its way to the site: the probe's handshake and the
    // upstream client's.
    for _ in 0..200 {
        if origin.handshakes() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(origin.handshakes() >= 2, "the request never reached the site");
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Nothing has ended yet; what is in flight is on record as that.
    let in_flight = proxy.reader().entries().unwrap();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(in_flight[0].json["unfinished"], true, "{}", in_flight[0].line);
    stream.send_reset(h2::Reason::CANCEL);
    drop(response);

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["incomplete"], true, "{line}");
    assert_eq!(line["url"], origin.url("/hang").as_str());
    assert_eq!(line["status"], 0);
    assert_eq!(proxy.reader().raw(1).unwrap().outcome, "incomplete");

    // The connection is still good for the next stream.
    let (ok, _) = send.send_request(get(&origin, "/after"), true).unwrap();
    assert_eq!(body_of(ok.await.unwrap()).await, b"ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_off_mismatch_is_an_error_not_a_translation() {
    // The site speaks HTTP/1.1 only; with the probe off the proxy cannot know that and
    // lets the client have HTTP/2.
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.probe = geist_core::Probe::Off;
    })
    .await;
    let client = proxied_client(&proxy_url(&proxy), &proxy.ca_pem(), true);
    let res = client.get(origin.url("/x")).send().await.unwrap();
    assert_eq!(res.version(), wreq::Version::HTTP_2);
    assert_eq!(res.status().as_u16(), 502);

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert!(line["err"].as_str().is_some_and(|e| !e.is_empty()), "{line}");
    assert_eq!(line["proto"], "HTTP/2.0");
    // The request was not quietly sent over HTTP/1.1 instead.
    assert!(origin.seen().is_empty(), "{:?}", origin.seen());
}

#[tokio::test(flavor = "multi_thread")]
async fn each_client_gets_the_version_it_offers_when_the_site_speaks_both() {
    let origin = origin_tls(&["h2", "http/1.1"]);
    let proxy = trusting(&origin).await;
    let h1 = proxied_client(&proxy_url(&proxy), &proxy.ca_pem(), false);
    assert_eq!(h1.get(origin.url("/one")).send().await.unwrap().version(), wreq::Version::HTTP_11);
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2", "http/1.1"]).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]), "h2 is preferred when both sides speak it");
    drop(tls);
    let h2 = proxied_client(&proxy_url(&proxy), &proxy.ca_pem(), true);
    assert_eq!(h2.get(origin.url("/two")).send().await.unwrap().version(), wreq::Version::HTTP_2);

    let versions: Vec<String> = origin.seen().iter().map(|s| s.version.clone()).collect();
    assert_eq!(versions, ["HTTP/1.1", "HTTP/2.0"]);
    let entries = proxy.entries(2).await;
    assert_eq!((entries[0].json["proto"].as_str(), entries[1].json["proto"].as_str()), (Some("HTTP/1.1"), Some("HTTP/2.0")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_ends_before_the_request_body_is_not_recorded_complete() {
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let mut send = h2_connection(&proxy, &origin).await;
    let request = http::Request::post(origin.url("/early")).body(()).unwrap();
    let (response, mut stream) = send.send_request(request, false).unwrap();
    // Part of a body that never ends.
    stream.send_data(Bytes::from_static(b"part of a body"), false).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), response).await.expect("no response").unwrap();
    assert_eq!(response.status(), 413);
    assert_eq!(body_of(response).await, b"too much");

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["status"], 413);
    assert_eq!(line["incomplete"], true, "the request was not sent in full, and the record calls it complete: {line}");
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.outcome, "incomplete");
    assert!(raw.notes.iter().any(|n| n.contains("request body") && n.contains("before")), "{:?}", raw.notes);
    drop(stream);
}

/// The lines of the connections' event logs (`raw/conn/NNNNNN.events.jsonl`) so far.
fn event_lines(proxy: &common::TestProxy) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(proxy.session_dir().join("raw/conn")) else { return Vec::new() };
    let mut lines = Vec::new();
    for entry in dir.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".events.jsonl")) {
        lines.extend(std::fs::read_to_string(entry.path()).unwrap_or_default().lines().map(str::to_string));
    }
    lines
}

/// Review finding A1: the client sent its whole body, the site answered without reading it,
/// and what the proxy still held of the body was dropped while the record said `complete`.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_body_the_site_did_not_wait_for_is_recorded_whole() {
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let mut send = h2_connection(&proxy, &origin).await;
    // Less than the stream's window: the proxy takes all of it whether or not the site does.
    let body = common::noise(250_000);
    let request = http::Request::post(origin.url("/early-held")).body(()).unwrap();
    let (response, mut stream) = send.send_request(request, false).unwrap();
    stream.send_data(Bytes::from(body.clone()), true).unwrap();
    // The site answers only when the proxy has the whole body: its last DATA frame is in
    // the connection's event log.
    let mut arrived = false;
    for _ in 0..400 {
        arrived = event_lines(&proxy).iter().any(|l| l.contains(r#""dir":"in""#) && l.contains(r#""type":"DATA""#) && l.contains("END_STREAM"));
        if arrived {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(arrived, "the request body never reached the proxy in full: {:#?}", event_lines(&proxy));
    origin.release();
    let response = tokio::time::timeout(Duration::from_secs(10), response).await.expect("no response").unwrap();
    assert_eq!(response.status(), 413);
    assert_eq!(body_of(response).await, b"too much");

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["status"], 413);
    assert_eq!(line["req_bytes"], body.len(), "the record does not have what the client sent: {line}");
    assert!(std::fs::read(proxy.reader().request_body_path(1)).unwrap() == body, "raw/000001.req differs from what was sent");
    // Both sides of the exchange are whole; that the site did not take the request is said.
    assert!(line.get("incomplete").is_none() && line.get("err").is_none(), "{line}");
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.outcome, "complete");
    assert!(raw.notes.iter().any(|n| n.contains("request body") && n.contains("without waiting")), "{:?}", raw.notes);
    // The site got less than that: it never read, and its window is smaller than the body.
    assert!(origin.seen().is_empty());
}

/// Review focus: flow control with large bodies both ways on several streams of one
/// connection. Nothing may stall, and every byte must be the one that was sent.
#[tokio::test(flavor = "multi_thread")]
async fn large_uploads_and_downloads_on_several_streams_at_once() {
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let send = h2_connection(&proxy, &origin).await;
    let mut streams = Vec::new();
    for n in 0..6usize {
        let send = send.clone();
        let url = origin.url(&format!("/echo/{n}"));
        let body = common::noise(1_500_000 + 1_000 * n);
        streams.push(tokio::spawn(async move {
            let mut send = send.ready().await.unwrap();
            let (response, mut up) = send.send_request(http::Request::post(url).body(()).unwrap(), false).unwrap();
            // The upload, as far as the proxy's windows allow at any time.
            let upload = async {
                let mut rest = Bytes::from(body.clone());
                while !rest.is_empty() {
                    up.reserve_capacity(rest.len().min(100_000));
                    let allowed = std::future::poll_fn(|cx| up.poll_capacity(cx)).await.expect("the stream ended").unwrap();
                    let piece = rest.split_to(allowed.min(rest.len()));
                    up.send_data(piece, rest.is_empty()).unwrap();
                }
            };
            let download = async { body_of(response.await.unwrap()).await };
            let ((), got) = tokio::join!(upload, download);
            assert!(got == body, "stream {n}: {} of {} bytes came back", got.len(), body.len());
            body.len()
        }));
    }
    let mut sizes = Vec::new();
    for stream in streams {
        sizes.push(tokio::time::timeout(Duration::from_secs(60), stream).await.expect("a stream is stuck").unwrap());
    }
    let entries = proxy.entries(6).await;
    let mut recorded: Vec<(u64, u64)> = entries.iter().map(|e| (e.json["req_bytes"].as_u64().unwrap(), e.json["res_bytes"].as_u64().unwrap())).collect();
    recorded.sort();
    assert_eq!(recorded, sizes.iter().map(|s| (*s as u64, *s as u64)).collect::<Vec<_>>());
    assert!(entries.iter().all(|e| e.json.get("incomplete").is_none() && e.json.get("err").is_none()));
}

/// What a client must not do ends its connection with GOAWAY, and the proxy serves on.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_breaks_the_protocol_gets_goaway_and_the_proxy_serves_on() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let origin = origin_tls(&["h2"]);
    let proxy = trusting(&origin).await;
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let mut tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    bytes.extend_from_slice(&frame(4, 0, 0, &[]));
    // A request on stream 2: a client's streams are odd.
    bytes.extend_from_slice(&frame(1, 0x5, 2, &block(&[(":method", "GET"), (":scheme", "https"), (":path", "/")])));
    tls.write_all(&bytes).await.unwrap();
    let mut all = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut all)).await.expect("the connection stayed open").ok();
    // The last frame is GOAWAY (type 7) with PROTOCOL_ERROR (1).
    let mut at = 0;
    let mut last = None;
    while at + 9 <= all.len() {
        let len = u32::from_be_bytes([0, all[at], all[at + 1], all[at + 2]]) as usize;
        last = Some((all[at + 3], all[at + 9..at + 9 + len].to_vec()));
        at += 9 + len;
    }
    let (kind, payload) = last.expect("no frames at all");
    assert_eq!((kind, &payload[4..8]), (7, &[0u8, 0, 0, 1][..]));
    assert!(origin.seen().is_empty());

    let client = proxied_client(&proxy_url(&proxy), &proxy.ca_pem(), true);
    assert_eq!(client.get(origin.url("/after")).send().await.unwrap().status().as_u16(), 200);
}

/// An HTTP/2 request (here composed, the version left to the site: HTTP/2 is what is expected)
/// whose cookie is in several field lines goes to a site that takes HTTP/1.1 joined into one
/// with "; " (RFC 9113 8.2.3). The record keeps the lines as given and says they were joined.
/// (A browser's mirrored HTTP/2 connection that the site answers in HTTP/1.1 goes the same
/// way; the tests' TLS client is not one that can be mirrored.)
#[tokio::test(flavor = "multi_thread")]
async fn cookie_lines_of_an_h2_request_are_joined_for_a_site_that_takes_http_1_1() {
    use geist_core::http1::Header;
    use geist_core::replay::{ComposeRequest, ReplayIdentity};
    let origin = origin_tls(&["http/1.1"]);
    let proxy = trusting(&origin).await;
    let headers = vec![Header::new("Host", origin.authority().as_bytes()), Header::new("cookie", b"a=1"), Header::new("x-one", b"1"), Header::new("cookie", b"b=2")];
    let request = ComposeRequest { method: "GET".into(), url: origin.url("/cookies"), headers, body: Vec::new(), proto: None };
    let seq = proxy.running().compose(request, ReplayIdentity::Profile("chrome_149".into())).await.unwrap();
    let entries = proxy.entries(1).await;
    let seen = origin.seen();
    assert_eq!(seen.len(), 1, "the request did not reach the site: {}", entries[0].line);
    assert_eq!(seen[0].version, "HTTP/1.1");
    let cookies: Vec<String> = seen[0].lines().into_iter().filter(|line| line.to_ascii_lowercase().starts_with("cookie:")).collect();
    assert_eq!(cookies, ["cookie: a=1; b=2"], "{:?}", seen[0].lines());
    let raw = proxy.reader().raw(seq).unwrap();
    assert_eq!(raw.req_headers.iter().filter(|h| h.name == "cookie").count(), 2, "{:?}", raw.req_headers);
    assert!(raw.notes.iter().any(|note| note.contains("cookie") && note.contains("joined")), "{:?}", raw.notes);
}
