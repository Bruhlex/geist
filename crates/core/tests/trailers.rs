//! Trailers: fields after the body. gRPC puts its status there.

mod common;

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use geist_core::http1::Header;

use common::{connect_through, origin_raw_h1, origin_tls, start_proxy, tls_connect};

async fn h2_client(proxy: &common::TestProxy, origin: &common::TlsOrigin) -> h2::client::SendRequest<Bytes> {
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.unwrap();
    let (send, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    send
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_response_trailers_reach_the_client_and_the_record() {
    let origin = origin_tls(&["h2"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let mut send = h2_client(&proxy, &origin).await;
    let request = http::Request::post(origin.url("/trailers")).header("content-type", "application/grpc").body(()).unwrap();
    let (response, mut up) = send.send_request(request, false).unwrap();
    up.send_data(Bytes::from_static(b"call"), true).unwrap();
    let mut body = response.await.unwrap().into_body();
    let mut data = Vec::new();
    while let Some(piece) = body.data().await {
        let piece = piece.unwrap();
        let _ = body.flow_control().release_capacity(piece.len());
        data.extend_from_slice(&piece);
    }
    assert_eq!(data, b"ok");
    let trailers = body.trailers().await.unwrap().expect("the response's trailers did not reach the client");
    assert_eq!(trailers.get("grpc-status").map(|v| v.as_bytes()), Some(&b"0"[..]));
    assert_eq!(trailers.get("grpc-message").map(|v| v.as_bytes()), Some(&b"fine"[..]));

    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.res_trailers, vec![Header::new("grpc-status", b"0"), Header::new("grpc-message", b"fine")]);
    assert_eq!(raw.outcome, "complete");
    let txt = proxy.reader().detail(1).unwrap();
    assert!(txt.ends_with("\n<<< RESPONSE TRAILERS\ngrpc-status: 0\ngrpc-message: fine\n"), "{txt}");
}

#[tokio::test(flavor = "multi_thread")]
async fn http2_request_trailers_are_recorded_and_said_not_to_be_forwarded() {
    let origin = origin_tls(&["h2"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let mut send = h2_client(&proxy, &origin).await;
    let (response, mut up) = send.send_request(http::Request::post(origin.url("/up")).body(()).unwrap(), false).unwrap();
    up.send_data(Bytes::from_static(b"body"), false).unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", http::HeaderValue::from_static("abc"));
    up.send_trailers(trailers).unwrap();
    assert_eq!(response.await.unwrap().status(), 200);

    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.req_trailers, vec![Header::new("x-checksum", b"abc")]);
    assert!(raw.notes.iter().any(|n| n.contains("request trailers") && n.contains("x-checksum") && n.contains("not sent on")), "{:?}", raw.notes);
    assert_eq!(origin.seen()[0].body, b"body");
    let txt = proxy.reader().detail(1).unwrap();
    assert!(txt.contains("\n>>> REQUEST TRAILERS (not sent on to the site)\nx-checksum: abc\n"), "{txt}");
}

#[tokio::test(flavor = "multi_thread")]
async fn http1_trailers_both_ways() {
    let origin = origin_raw_h1();
    origin.respond_with(&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n2\r\nok\r\n0\r\nX-Sum: abc\r\n\r\n"[..]);
    let proxy = start_proxy(|_| {}).await;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nTE: trailers\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nTrailer: X-Req-Sum\r\n\r\n4\r\nWiki\r\n0\r\nX-Req-Sum: 9\r\n\r\n",
        origin.url("/t"),
        origin.authority()
    );
    let mut io = TcpStream::connect(proxy.addr).await.unwrap();
    io.write_all(request.as_bytes()).await.unwrap();
    let all = String::from_utf8_lossy(&common::read_to_close(&mut io).await).to_lowercase();
    assert!(all.starts_with("http/1.1 200 ok\r\n"), "{all}");

    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    // The request's trailers: on record, and the record says they went no further.
    assert_eq!(raw.req_trailers, vec![Header::new("X-Req-Sum", b"9")]);
    assert!(raw.notes.iter().any(|n| n.contains("request trailers") && n.contains("not sent on")), "{:?}", raw.notes);
    assert_eq!(origin.seen()[0].body, b"Wiki");
    // The response's came through to the client (names as the upstream client hands them
    // over: lower case) and to the record.
    assert!(all.ends_with("0\r\nx-sum: abc\r\n\r\n"), "{all:?}");
    assert_eq!(raw.res_trailers, vec![Header::new("x-sum", b"abc")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn te_trailers_is_kept_on_http2() {
    let origin = origin_tls(&["h2"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let mut send = h2_client(&proxy, &origin).await;
    let request = http::Request::get(origin.url("/trailers")).header("te", "trailers").header("x-a", "1").body(()).unwrap();
    let (response, _) = send.send_request(request, true).unwrap();
    assert_eq!(response.await.unwrap().status(), 200);
    proxy.entries(1).await;
    // gRPC servers look for it: without it some send no trailers at all.
    assert_eq!(origin.seen()[0].header("te"), Some(&b"trailers"[..]));
    let notes = proxy.reader().raw(1).unwrap().notes;
    assert!(!notes.iter().any(|n| n.contains("not forwarded")), "{notes:?}");
}
