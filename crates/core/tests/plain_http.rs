//! Plain HTTP through the proxy port: a raw client writes bytes, a raw origin keeps what it
//! received, and the session is read back from disk.

mod common;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use common::{origin_gated, origin_raw_h1, raw_exchange, read_response, read_response_head, start_proxy};

fn names(headers: &[geist_core::http1::Header]) -> Vec<(String, String)> {
    headers.iter().map(|h| (h.name.clone(), String::from_utf8_lossy(&h.value).into_owned())).collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn forwards_and_records_a_plain_request() {
    let origin = origin_raw_h1();
    origin.respond_with(&b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nX-Site: yes\r\nContent-Length: 5\r\n\r\nhello"[..]);
    let proxy = start_proxy(|_| {}).await;
    let host = origin.authority();
    let url = origin.url("/submit?x=1");

    let request = format!("POST {url} HTTP/1.1\r\nhOsT: {host}\r\nX-b: 2\r\naCCept: */*\r\nContent-Length: 3\r\nx-A: 1\r\n\r\nabc");
    let res = raw_exchange(proxy.addr, "POST", request.as_bytes()).await;
    assert_eq!(res.status, 201, "{}", res.head);
    assert!(res.head.starts_with("HTTP/1.1 201 Created\r\n"), "{}", res.head);
    assert_eq!(res.body, b"hello");
    assert_eq!(res.header("x-site").as_deref(), Some("yes"));
    assert_eq!(res.header("content-length").as_deref(), Some("5"));

    // The site got the client's head: its order, its spelling, in origin form.
    let seen = origin.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        String::from_utf8_lossy(&seen[0].head),
        format!("POST /submit?x=1 HTTP/1.1\r\nhOsT: {host}\r\nX-b: 2\r\naCCept: */*\r\nContent-Length: 3\r\nx-A: 1\r\n\r\n")
    );
    assert_eq!(seen[0].body, b"abc");

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["kind"], "http");
    assert_eq!(line["method"], "POST");
    assert_eq!(line["url"], url.as_str());
    assert_eq!(line["status"], 201);
    assert_eq!(line["req_bytes"], 3);
    assert_eq!(line["res_bytes"], 5);
    assert_eq!(line["host"], "127.0.0.1");
    assert_eq!(line["proto"], "HTTP/1.1");
    assert_eq!(line["upstream"], "mirror");
    assert!(line["client"].as_str().unwrap().starts_with("127.0.0.1:"), "{line}");
    assert!(line.get("err").is_none() && line.get("incomplete").is_none(), "{line}");

    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(
        names(&raw.req_headers),
        pairs(&[("hOsT", &host), ("X-b", "2"), ("aCCept", "*/*"), ("Content-Length", "3"), ("x-A", "1")])
    );
    assert_eq!(raw.outcome, "complete");
    assert_eq!(std::fs::read(proxy.reader().request_body_path(1)).unwrap(), b"abc");
    assert_eq!(std::fs::read(proxy.reader().response_body_path(1)).unwrap(), b"hello");
}

#[tokio::test(flavor = "multi_thread")]
async fn two_requests_on_one_connection() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let mut io = proxy.connect().await;
    for path in ["/one", "/two"] {
        let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url(path), origin.authority());
        io.write_all(request.as_bytes()).await.unwrap();
        let res = read_response(&mut io, "GET").await.unwrap();
        assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]), "{}", res.head);
    }
    let targets: Vec<String> = origin.seen().iter().map(|s| s.target.clone()).collect();
    assert_eq!(targets, ["/one", "/two"]);
    let entries = proxy.entries(2).await;
    assert!(entries[0].json["url"].as_str().unwrap().ends_with("/one"));
    assert!(entries[1].json["url"].as_str().unwrap().ends_with("/two"));
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_close_is_honoured() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let mut io = proxy.connect().await;
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", origin.url("/"), origin.authority());
    io.write_all(request.as_bytes()).await.unwrap();
    let all = common::read_to_close(&mut io).await;
    let text = String::from_utf8_lossy(&all);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n") && text.ends_with("\r\n\r\nok"), "{text}");
    assert!(text.to_ascii_lowercase().contains("\r\nconnection: close\r\n"), "{text}");
    // The hop's own header did not travel on.
    assert!(origin.seen()[0].header("connection").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn origin_form_request_gets_400() {
    let proxy = start_proxy(|_| {}).await;
    let res = raw_exchange(proxy.addr, "GET", b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n").await;
    assert_eq!(res.status, 400, "{}", res.head);
    let entries = proxy.entries(1).await;
    assert!(entries[0].json["err"].as_str().unwrap().contains("origin-form"), "{}", entries[0].line);
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_head_gets_400_and_proxy_survives() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;

    // A header block of one megabyte.
    let mut big = b"GET http://example.test/ HTTP/1.1\r\n".to_vec();
    while big.len() < 1024 * 1024 {
        big.extend_from_slice(b"X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    big.extend_from_slice(b"\r\n");
    let mut io = TcpStream::connect(proxy.addr).await.unwrap();
    // The proxy answers and closes without reading it all; the write may be cut off.
    let _ = io.write_all(&big).await;
    let mut answer = vec![0u8; 12];
    io.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, b"HTTP/1.1 400");
    drop(io);

    let mut io = TcpStream::connect(proxy.addr).await.unwrap();
    io.write_all(b"\x01\x02 this is not http\r\n\r\n").await.unwrap();
    let all = common::read_to_close(&mut io).await;
    assert!(all.starts_with(b"HTTP/1.1 400 Bad Request\r\n"), "{}", String::from_utf8_lossy(&all));

    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/after"), origin.authority());
    let res = raw_exchange(proxy.addr, "GET", request.as_bytes()).await;
    assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]));

    let entries = proxy.entries(3).await;
    let failed: Vec<_> = entries.iter().filter(|e| e.json.get("err").is_some()).collect();
    assert_eq!(failed.len(), 2, "{entries:#?}");
    for e in failed {
        assert_eq!(e.json["method"], "-", "{}", e.line);
    }
    assert_eq!(entries.iter().filter(|e| e.json["status"] == 200).count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn streams_body_before_upstream_finishes() {
    const MB: usize = 1024 * 1024;
    let body = common::noise(2 * MB);
    let mut first = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    first.extend_from_slice(&body[..MB]);
    let origin = origin_gated(first, body[MB..].to_vec());
    let proxy = start_proxy(|_| {}).await;

    let mut io = proxy.connect().await;
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/big"), origin.addr);
    io.write_all(request.as_bytes()).await.unwrap();
    let (head, _) = tokio::time::timeout(Duration::from_secs(10), read_response_head(&mut io)).await.expect("no head").unwrap();
    assert_eq!(head.status, 200);

    // The origin is still holding the second half back: the first must already be here.
    let mut got = vec![0u8; MB];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut got))
        .await
        .expect("the first megabyte did not arrive while the origin was still sending")
        .unwrap();
    assert_eq!(got, &body[..MB]);
    // And on disk as it passed, before the exchange has ended.
    let on_disk = std::fs::metadata(proxy.session_dir().join("raw/000001.res")).unwrap().len();
    assert!(on_disk >= MB as u64, "{on_disk} bytes in raw/ so far");
    // Still in flight: nothing has ended, and the record says exactly that.
    let in_flight = proxy.reader().entries().unwrap();
    assert!(in_flight.iter().all(|e| e.json["unfinished"] == true), "{in_flight:#?}");
    assert_eq!(in_flight.len(), 1);

    origin.release();
    let mut rest = vec![0u8; MB];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut rest)).await.expect("the rest did not arrive").unwrap();
    assert_eq!(rest, &body[MB..]);

    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["res_bytes"], 2 * MB);
    assert_eq!(std::fs::read(proxy.reader().response_body_path(1)).unwrap(), body);
}

#[tokio::test(flavor = "multi_thread")]
async fn body_without_a_length_is_chunked_to_the_client() {
    // Server-sent events and the like: no length, the origin ends by closing.
    let origin = origin_gated(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n".to_vec(), b"data: 2\n\n".to_vec());
    let proxy = start_proxy(|_| {}).await;
    let mut io = proxy.connect().await;
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/events"), origin.addr);
    io.write_all(request.as_bytes()).await.unwrap();
    let (head, text) = read_response_head(&mut io).await.unwrap();
    assert_eq!(geist_core::http1::header(&head.headers, "transfer-encoding"), Some(&b"chunked"[..]), "{text}");
    // The first event arrives while the stream is open: one chunk, framed by the proxy.
    let mut first = vec![0u8; "9\r\ndata: 1\n\n\r\n".len()];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut first)).await.expect("first event held back").unwrap();
    assert_eq!(first, b"9\r\ndata: 1\n\n\r\n");
    origin.release();
    // The end of the stream is the last chunk; the connection stays open for more requests.
    let mut rest = vec![0u8; "9\r\ndata: 2\n\n\r\n0\r\n\r\n".len()];
    tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut rest)).await.expect("the stream did not end").unwrap();
    assert_eq!(rest, b"9\r\ndata: 2\n\n\r\n0\r\n\r\n", "{}", String::from_utf8_lossy(&rest));
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["res_bytes"], 18);
    assert!(entries[0].json.get("incomplete").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn client_disconnect_mid_body_is_recorded_incomplete() {
    const SIZE: usize = 10 * 1024 * 1024;
    let body = common::noise(SIZE);
    let origin = origin_raw_h1();
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n").into_bytes();
    response.extend_from_slice(&body);
    origin.respond_with(response);
    let proxy = start_proxy(|_| {}).await;

    let mut io = proxy.connect().await;
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/big"), origin.authority());
    io.write_all(request.as_bytes()).await.unwrap();
    let (head, _) = read_response_head(&mut io).await.unwrap();
    assert_eq!(head.status, 200);
    let mut part = vec![0u8; 100_000];
    io.read_exact(&mut part).await.unwrap();
    assert_eq!(part, &body[..100_000]);
    drop(io);

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["incomplete"], true, "{line}");
    assert_eq!(line["status"], 200);
    let recorded = std::fs::read(proxy.reader().response_body_path(1)).unwrap();
    assert!(recorded.len() >= 100_000 && recorded.len() < SIZE, "{} bytes recorded", recorded.len());
    assert_eq!(line["res_bytes"], recorded.len());
    assert!(recorded == body[..recorded.len()], "raw/000001.res is not a prefix of what the origin sent");
    assert_eq!(proxy.reader().raw(1).unwrap().outcome, "incomplete");
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_failure_is_502_and_recorded() {
    // A port nothing listens on.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let proxy = start_proxy(|_| {}).await;
    let request = format!("GET http://{dead}/x HTTP/1.1\r\nHost: {dead}\r\n\r\n");
    let res = raw_exchange(proxy.addr, "GET", request.as_bytes()).await;
    assert_eq!(res.status, 502, "{}", res.head);
    assert!(res.head.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{}", res.head);
    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert!(line["err"].as_str().is_some_and(|e| !e.is_empty()), "{line}");
    assert_eq!(line["method"], "GET");
    // The 502 is the proxy's, not the site's: the record has no response head.
    assert_eq!(line["status"], 0);
    let text = proxy.reader().detail(1).unwrap();
    assert!(text.contains("<<< ERROR") && !text.contains("<<< RESPONSE"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn non_adjacent_duplicates_are_noted_on_the_exchange() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nCookie: a=1\r\nX: y\r\nCookie: b=2\r\n\r\n",
        origin.url("/"),
        origin.authority()
    );
    let res = raw_exchange(proxy.addr, "GET", request.as_bytes()).await;
    assert_eq!(res.status, 200);
    proxy.entries(1).await;
    let text = proxy.reader().detail(1).unwrap();
    assert!(text.contains("note: upstream header order differs: the lines of Cookie"), "{text}");
    // What the client sent is still what the record shows.
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(names(&raw.req_headers)[1..], pairs(&[("Cookie", "a=1"), ("X", "y"), ("Cookie", "b=2")]));
    assert!(raw.notes.iter().any(|n| n.contains("Cookie")));
}

#[tokio::test(flavor = "multi_thread")]
async fn chunked_upload_arrives_whole_and_is_noted() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        origin.url("/up"),
        origin.authority()
    );
    let res = raw_exchange(proxy.addr, "POST", request.as_bytes()).await;
    assert_eq!(res.status, 200, "{}", res.head);
    assert_eq!(origin.seen()[0].body, b"Wikipedia");
    proxy.entries(1).await;
    assert_eq!(std::fs::read(proxy.reader().request_body_path(1)).unwrap(), b"Wikipedia");
    let raw = proxy.reader().raw(1).unwrap();
    assert!(raw.notes.iter().any(|n| n.contains("chunked")), "{:?}", raw.notes);
    assert!(names(&raw.req_headers).contains(&("Transfer-Encoding".to_string(), "chunked".to_string())));
}

#[tokio::test(flavor = "multi_thread")]
async fn expect_100_continue_is_answered_by_the_proxy() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let mut io = proxy.connect().await;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n",
        origin.url("/up"),
        origin.authority()
    );
    io.write_all(request.as_bytes()).await.unwrap();
    // A client like curl holds the body back until it is told to go on.
    let mut interim = vec![0u8; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
    tokio::time::timeout(Duration::from_secs(5), io.read_exact(&mut interim)).await.expect("no 100 Continue").unwrap();
    assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    io.write_all(b"body").await.unwrap();
    let res = read_response(&mut io, "POST").await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(origin.seen()[0].body, b"body");
    proxy.entries(1).await;
    assert!(proxy.reader().raw(1).unwrap().notes.iter().any(|n| n.contains("100")));
}

#[tokio::test(flavor = "multi_thread")]
async fn head_response_keeps_its_length_and_has_no_body() {
    let origin = origin_raw_h1();
    origin.respond_with(&b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"[..]);
    let proxy = start_proxy(|_| {}).await;
    let mut io = proxy.connect().await;
    let request = format!("HEAD {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/"), origin.authority());
    io.write_all(request.as_bytes()).await.unwrap();
    let res = read_response(&mut io, "HEAD").await.unwrap();
    assert_eq!(res.header("content-length").as_deref(), Some("1234"));
    assert!(res.header("transfer-encoding").is_none(), "{}", res.head);
    // The connection is still usable: nothing of a body was written.
    origin.respond_with(common::OK_RESPONSE);
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/"), origin.authority());
    io.write_all(request.as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut io, "GET").await.unwrap().body, b"ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn content_length_beside_chunked_is_refused_not_forwarded_truncated() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        origin.url("/smuggle"),
        origin.authority()
    );
    let mut io = TcpStream::connect(proxy.addr).await.unwrap();
    io.write_all(request.as_bytes()).await.unwrap();
    let all = common::read_to_close(&mut io).await;
    assert!(all.starts_with(b"HTTP/1.1 400 Bad Request\r\n"), "{}", String::from_utf8_lossy(&all));
    // The site never saw a request whose end it and the proxy read differently.
    assert!(origin.seen().is_empty(), "{:?}", origin.seen());
    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["status"], 0, "{line}");
    let err = line["err"].as_str().unwrap();
    assert!(err.contains("content-length") && err.contains("transfer-encoding"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_cannot_be_written_does_not_stop_the_traffic() {
    use std::os::unix::fs::PermissionsExt;
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let raw_dir = proxy.session_dir().join("raw");
    std::fs::set_permissions(&raw_dir, std::fs::Permissions::from_mode(0o500)).unwrap();

    let request = format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 4\r\n\r\nbody", origin.url("/x"), origin.authority());
    let res = raw_exchange(proxy.addr, "POST", request.as_bytes()).await;
    let entries = proxy.entries(1).await;
    std::fs::set_permissions(&raw_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // The client and the site got everything.
    assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]));
    assert_eq!(origin.seen()[0].body, b"body");
    // And the record says that it is not one.
    let line = &entries[0].json;
    assert!(line["err"].as_str().is_some_and(|e| e.starts_with("recording failed: ")), "{line}");
    assert_eq!(line["status"], 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn request_head_is_kept_byte_for_byte_in_raw() {
    use std::os::unix::fs::PermissionsExt;
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let dir = proxy.session_dir();

    // No space after one colon, padding around another value.
    let head = format!("GET {} HTTP/1.1\r\nhOsT:{}\r\nX-Sp:   padded  \r\nX-Plain: 1\r\n\r\n", origin.url("/spaced"), origin.authority());
    let res = raw_exchange(proxy.addr, "GET", head.as_bytes()).await;
    assert_eq!(res.status, 200);
    proxy.entries(1).await;
    assert_eq!(std::fs::read(dir.join("raw/000001.reqhead")).unwrap(), head.as_bytes());
    assert_eq!(std::fs::metadata(dir.join("raw/000001.reqhead")).unwrap().permissions().mode() & 0o777, 0o600);
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.req_head.as_deref(), Some("raw/000001.reqhead"));
    // The readable file shows the lines as they were sent, and says where the bytes are.
    let txt = proxy.reader().detail(1).unwrap();
    assert!(txt.contains(&format!("\nhOsT:{}\nX-Sp:   padded  \nX-Plain: 1\n", origin.authority())), "{txt}");
    assert!(txt.contains("raw/000001.reqhead"), "{txt}");
    // What was forwarded is spelled `Name: value`, and the exchange says that this differs.
    assert_eq!(origin.seen()[0].lines(), [format!("hOsT: {}", origin.authority()), "X-Sp: padded".to_string(), "X-Plain: 1".to_string()]);
    assert!(raw.notes.iter().any(|n| n.contains("white space") && n.contains("hOsT") && n.contains("X-Sp") && !n.contains("X-Plain")), "{:?}", raw.notes);

    // Bare LF line ends.
    let head = format!("GET {} HTTP/1.1\nHost: {}\n\n", origin.url("/lf"), origin.authority());
    let res = raw_exchange(proxy.addr, "GET", head.as_bytes()).await;
    assert_eq!(res.status, 200);
    proxy.entries(2).await;
    assert_eq!(std::fs::read(dir.join("raw/000002.reqhead")).unwrap(), head.as_bytes());
    let raw = proxy.reader().raw(2).unwrap();
    assert!(raw.notes.iter().any(|n| n.contains("LF")), "{:?}", raw.notes);
    assert!(origin.seen()[1].head.ends_with(b"\r\n\r\n"));

    // A head the proxy refuses is kept as well: it is the only record of what came.
    let garbage = b"\x01\x02 this is not http\r\nX-Still: here\r\n\r\n";
    let mut io = TcpStream::connect(proxy.addr).await.unwrap();
    io.write_all(garbage).await.unwrap();
    let all = common::read_to_close(&mut io).await;
    assert!(all.starts_with(b"HTTP/1.1 400"), "{}", String::from_utf8_lossy(&all));
    proxy.entries(3).await;
    let kept = std::fs::read(dir.join("raw/000003.reqhead")).unwrap();
    assert!(kept.starts_with(b"\x01\x02 this is not http\r\n"), "{kept:?}");
    let txt = proxy.reader().detail(3).unwrap();
    assert!(txt.contains("\n\\x01\\x02 this is not http\n"), "{txt}");
}

#[tokio::test(flavor = "multi_thread")]
async fn client_hangup_while_the_site_is_silent_ends_the_exchange() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    // No body, and the site never answers `/hang`.
    let mut io = TcpStream::connect(proxy.addr).await.unwrap();
    io.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/hang"), origin.authority()).as_bytes()).await.unwrap();
    for _ in 0..200 {
        if !origin.seen().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(origin.seen().len(), 1, "the request never reached the site");
    drop(io);

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["incomplete"], true, "{line}");
    assert_eq!(line["status"], 0);
    assert!(line.get("unfinished").is_none(), "{line}");
    assert_eq!(proxy.reader().raw(1).unwrap().outcome, "incomplete");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http10_request_is_noted_as_sent_on_in_http11() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let mut io = TcpStream::connect(proxy.addr).await.unwrap();
    io.write_all(format!("GET {} HTTP/1.0\r\nHost: {}\r\n\r\n", origin.url("/old"), origin.authority()).as_bytes()).await.unwrap();
    let all = common::read_to_close(&mut io).await;
    assert!(all.starts_with(b"HTTP/1.1 200 OK\r\n") && all.ends_with(b"ok"), "{}", String::from_utf8_lossy(&all));
    proxy.entries(1).await;
    assert_eq!(origin.seen()[0].version, "HTTP/1.1");
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.proto, "HTTP/1.0");
    assert!(raw.notes.iter().any(|n| n.contains("HTTP/1.0") && n.contains("HTTP/1.1")), "{:?}", raw.notes);
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_named_in_connection_stay_on_the_hop_and_the_record_says_which() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close, X-Hop\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\nX-Keep: 2\r\nProxy-Connection: keep-alive\r\n\r\n",
        origin.url("/hop"),
        origin.authority()
    );
    let res = raw_exchange(proxy.addr, "GET", request.as_bytes()).await;
    assert_eq!(res.status, 200);
    proxy.entries(1).await;
    assert_eq!(origin.seen()[0].lines(), [format!("Host: {}", origin.authority()), "X-Keep: 2".to_string()]);
    let notes = proxy.reader().raw(1).unwrap().notes;
    let note = notes.iter().find(|n| n.contains("not forwarded")).unwrap_or_else(|| panic!("no note: {notes:?}"));
    for name in ["Connection", "X-Hop", "Keep-Alive", "Proxy-Connection"] {
        assert!(note.contains(name), "{name} is missing from: {note}");
    }
    assert!(!note.contains("X-Keep") && !note.contains("Host"), "{note}");

    // Nothing dropped, nothing said.
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nX-Keep: 2\r\n\r\n", origin.url("/plain"), origin.authority());
    raw_exchange(proxy.addr, "GET", request.as_bytes()).await;
    proxy.entries(2).await;
    let notes = proxy.reader().raw(2).unwrap().notes;
    assert!(!notes.iter().any(|n| n.contains("not forwarded")), "{notes:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_ends_before_the_request_body_is_not_recorded_complete() {
    // The site answers on the head alone and reads no body.
    let origin = origin_gated(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 8\r\n\r\ntoo much".to_vec(), Vec::new());
    let proxy = start_proxy(|_| {}).await;
    let mut io = tokio::io::BufReader::new(TcpStream::connect(proxy.addr).await.unwrap());
    // Four bytes of the ten announced.
    io.write_all(format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 10\r\n\r\npart", origin.url("/early"), origin.addr).as_bytes()).await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(10), read_response(&mut io, "POST")).await.expect("no response").unwrap();
    assert_eq!((res.status, res.body.as_slice()), (413, &b"too much"[..]));

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["status"], 413);
    assert_eq!(line["incomplete"], true, "{line}");
    let raw = proxy.reader().raw(1).unwrap();
    assert!(raw.notes.iter().any(|n| n.contains("request body") && n.contains("before")), "{:?}", raw.notes);
    assert_eq!(line["req_bytes"], 4);
    origin.release();
}
