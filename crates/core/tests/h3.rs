//! HTTP/3 (stage 6, task 4): requests read off QUIC, on their way to sites and into the
//! record. The client is `quinn` + `h3` trusting the proxy's CA, at the `--h3` listener;
//! the sites are on 127.0.0.1 (TCP for `--h3-upstream h2`, an HTTP/3 site for `quic`).

mod common;
#[path = "common/h3.rs"]
mod h3c;
#[path = "common/site.rs"]
mod site;

use std::time::Duration;

use bytes::{Buf, Bytes};
use serde_json::{Value, json};
use geist_core::http1::Header;
use geist_core::rules::{Edit, Rules};
use geist_core::{Config, H3Upstream};

const LONG: Duration = Duration::from_secs(10);

/// A proxy with the `--h3` listener that trusts `roots` upstream.
async fn h3_proxy(roots: &str, configure: impl FnOnce(&mut Config)) -> common::TestProxy {
    let roots = roots.to_string();
    common::start_proxy(move |cfg| {
        cfg.quic.listen = Some("127.0.0.1:0".parse().unwrap());
        cfg.upstream.extra_roots_pem = Some(roots);
        configure(cfg);
    })
    .await
}

/// An HTTP/3 session with the proxy's listener, for `name`.
async fn session(proxy: &common::TestProxy, name: &str) -> (quinn::Endpoint, quinn::Connection, h3c::SendRequest) {
    let client = h3c::loopback_client(&proxy.ca_pem());
    let connecting = client.connect(proxy.running().h3_addr().unwrap(), name).unwrap();
    let conn = tokio::time::timeout(LONG, connecting).await.expect("no QUIC handshake within 10 s").expect("the QUIC handshake failed");
    let send = h3c::session(conn.clone()).await;
    (client, conn, send)
}

fn conn_record(proxy: &common::TestProxy, conn: u64) -> Value {
    serde_json::from_str(&proxy.reader().connection_json(conn).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_h3_request_reaches_an_h2_only_site() {
    let origin = common::origin_tls(&["h2"]);
    let proxy = h3_proxy(&origin.root_pem, |_| {}).await;
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;
    let res = h3c::get(&mut h3, &format!("https://localhost:{}/only-h2", origin.addr.port())).await;
    assert_eq!((res.status, &res.body[..]), (200, &b"ok"[..]));

    let entries = proxy.entries(1).await;
    let raw = proxy.reader().raw(entries[0].seq).unwrap();
    assert_eq!((raw.proto.as_str(), raw.outcome.as_str(), raw.status), ("HTTP/3", "complete", 200));
    // It says how it went on: HTTP/3 to the proxy, HTTP/2 to the site.
    assert!(raw.notes.iter().any(|n| n.contains("HTTP/3") && n.contains("HTTP/2.0") && n.contains("--h3-upstream h2")), "{:?}", raw.notes);
    let seen = origin.seen();
    assert_eq!((seen.len(), seen[0].version.as_str(), seen[0].target.as_str()), (1, "HTTP/2.0", "/only-h2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_h3_request_goes_upstream_as_the_mirrored_client_over_h2_by_default() {
    let site = site::site(&["h2"]);
    let proxy = h3_proxy(&site.root_pem, |_| {}).await;
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;
    let url = site.url("/as-the-client");
    let res = h3c::get(&mut h3, &url).await;
    assert_eq!(res.status, 200);

    // A QUIC hello is never the one the client sends over TCP, so the mirror machinery
    // stands in with the nearest profile of the client's family (here by its User-Agent),
    // and says why — on the exchange and on the connection.
    let entries = proxy.entries(1).await;
    let raw = proxy.reader().raw(entries[0].seq).unwrap();
    assert_eq!(raw.identity.as_deref(), Some("nearest:chrome_149"), "{raw:#?}");
    let record = conn_record(&proxy, raw.conn.unwrap());
    assert_eq!((record["identity"]["kind"].as_str(), record["identity"]["profile"].as_str()), (Some("nearest"), Some("chrome_149")), "{record:#}");
    assert!(record["identity"]["why"].as_str().unwrap().contains("came over QUIC"), "{record:#}");

    // The site saw that profile over HTTP/2: the same hello as the browser it stands for
    // sends straight to it.
    let store = wreq::tls::trust::CertStore::builder().add_stack_pem_certs(site.root_pem.as_bytes()).build().unwrap();
    let direct = wreq::Client::builder().emulation(wreq_util::Emulation::builder().profile(site::profile("chrome_149")).build()).tls_cert_store(store).no_proxy().build().unwrap();
    assert_eq!(direct.get(site.url("/direct")).send().await.unwrap().status().as_u16(), 200);
    let visits = site.visits();
    assert_eq!(visits.len(), 2, "{visits:#?}");
    assert!(visits[0].h2.is_some(), "the request did not reach the site over HTTP/2");
    // JA4: the profile permutes its extensions for every connection, as Chrome does.
    assert_eq!(visits[0].hello.ja4().ja4, visits[1].hello.ja4().ja4, "the site saw another hello than the profile's");
    assert_eq!(visits[0].h2.as_ref().map(|h2| h2.akamai()), visits[1].h2.as_ref().map(|h2| h2.akamai()), "the site saw another HTTP/2 opening than the profile's");
}

#[tokio::test(flavor = "multi_thread")]
async fn with_h3_upstream_quic_it_goes_out_over_quic_labelled_plain_quic() {
    let site = h3c::h3_site(false);
    let proxy = h3_proxy(&site.root_pem, |cfg| cfg.quic.upstream = H3Upstream::Quic).await;
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;
    let res = h3c::get(&mut h3, &site.url("/over-quic")).await;
    assert_eq!((res.status, res.header("x-site").as_deref(), &res.body[..]), (200, Some("h3"), &b"ok"[..]));
    assert_eq!(site.seen().len(), 1);
    assert_eq!(site.seen()[0].uri, site.url("/over-quic"));

    let entries = proxy.entries(1).await;
    let raw = proxy.reader().raw(entries[0].seq).unwrap();
    assert_eq!((raw.proto.as_str(), raw.identity.as_deref()), ("HTTP/3", Some("plain-quic")), "{raw:#?}");
    assert!(raw.notes.iter().any(|n| n.contains("QUIC") && n.contains("without browser emulation")), "{:?}", raw.notes);
    let record = conn_record(&proxy, raw.conn.unwrap());
    assert_eq!(record["identity"]["kind"], "plain-quic", "{record:#}");

    // A repeat goes out as the record's did: over QUIC, as plain-quic.
    let seqs = proxy.running().repeat(entries[0].seq, 1, 1, Duration::ZERO).await.unwrap();
    proxy.entries(2).await;
    let repeat = proxy.reader().raw(seqs[0]).unwrap();
    assert_eq!((repeat.identity.as_deref(), repeat.proto.as_str(), repeat.status), (Some("plain-quic"), "HTTP/3", 200), "{repeat:#?}");
    assert_eq!(site.seen().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_and_breakpoints_apply_to_h3_requests() {
    let origin = common::origin_tls(&["h2"]);
    let port = origin.addr.port();
    let proxy = h3_proxy(&origin.root_pem, |_| {}).await;
    let rules = json!({"version": 1,
        "block": [{"match": {"path": "/blocked*"}, "action": "403"}],
        "rewrite": [{"match": {"path": "/rewritten*"}, "steps": [{"where": "request", "what": "header", "op": "set", "name": "X-Changed", "value": "1"}]}],
        "breakpoints": [{"match": {"path": "*bp*"}, "request": true, "response": false}]});
    proxy.running().set_rules(Rules::from_json(&rules).unwrap()).unwrap();
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;

    // Blocked: the proxy answers, the site sees nothing.
    let res = h3c::get(&mut h3, &format!("https://localhost:{port}/blocked")).await;
    assert_eq!(res.status, 403);
    // Rewritten on its way.
    let res = h3c::get(&mut h3, &format!("https://localhost:{port}/rewritten")).await;
    assert_eq!(res.status, 200);
    let seen = origin.seen();
    assert_eq!(seen.len(), 1, "{seen:#?}");
    assert_eq!((seen[0].target.as_str(), seen[0].header("x-changed")), ("/rewritten", Some(&b"1"[..])));

    // Held at a breakpoint, then let go with an edit.
    let mut held_h3 = h3.clone();
    let url = format!("https://localhost:{port}/bp-here");
    let waiting = tokio::spawn(async move { h3c::request(&mut held_h3, "GET", &url, &[("user-agent", h3c::CHROME_UA)], b"").await });
    let mut held = Vec::new();
    for _ in 0..200 {
        held = proxy.running().held();
        if !held.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(held.len(), 1, "nothing was held");
    assert_eq!(origin.seen().len(), 1, "a held request reached the site");
    let edit = Edit::from_json(&json!({"headers": [["user-agent", h3c::CHROME_UA], ["X-Edited", "yes"]]})).unwrap();
    proxy.running().resume_held(held[0].id, Some(edit)).unwrap();
    let res = waiting.await.unwrap().unwrap();
    assert_eq!(res.status, 200);
    let seen = origin.seen();
    assert_eq!((seen.len(), seen[1].header("x-edited")), (2, Some(&b"yes"[..])));

    // All three on record, with the rules that touched them.
    let entries = proxy.entries(3).await;
    let by_url = |path: &str| entries.iter().map(|e| proxy.reader().raw(e.seq).unwrap()).find(|raw| raw.url.ends_with(path)).unwrap();
    assert_eq!(by_url("/blocked").rules, ["block#0"]);
    assert_eq!(by_url("/rewritten").rules, ["rewrite#0"]);
    assert_eq!(by_url("/bp-here").rules, ["breakpoints#0"]);
    assert!(entries.iter().all(|e| e.json["proto"] == "HTTP/3"));
}

/// Sends `body` in pieces as the proxy's windows let it, and reads the response at the
/// same time.
async fn exchange_streaming(mut send: h3c::SendRequest, url: String, body: Vec<u8>) -> (u16, Vec<u8>) {
    let request = http::Request::post(url).body(()).unwrap();
    let stream = send.send_request(request).await.unwrap();
    let (mut up, mut down) = stream.split();
    let upload = async {
        for piece in body.chunks(64 * 1024) {
            up.send_data(Bytes::copy_from_slice(piece)).await.unwrap();
        }
        up.finish().await.unwrap();
    };
    let download = async {
        let head = down.recv_response().await.unwrap();
        let mut got = Vec::new();
        while let Some(mut piece) = down.recv_data().await.unwrap() {
            while piece.has_remaining() {
                let chunk = piece.chunk().to_vec();
                piece.advance(chunk.len());
                got.extend_from_slice(&chunk);
            }
        }
        (head.status().as_u16(), got)
    };
    let ((), answer) = tokio::join!(upload, download);
    answer
}

/// An HTTP/2 site over TLS that streams and says what it saw, for what must pass without
/// being held: `/up` reads the request body and says when its first bytes came; `/down` sends
/// [`DOWN`] bytes, the first MiB, then the rest only once the test says the client has the
/// first bytes; `/cut` sends a head and a piece and then waits, and says when the stream is
/// reset under it.
struct StreamingSite {
    addr: std::net::SocketAddr,
    root_pem: String,
    first_up: std::sync::Arc<tokio::sync::Notify>,
    client_has_first: std::sync::Arc<tokio::sync::Notify>,
    reset: std::sync::Arc<tokio::sync::Notify>,
}

const MIB: usize = 1024 * 1024;
const DOWN: usize = 4 * MIB;

/// Sends `data` on an HTTP/2 stream as its windows let it; `false` when the stream is gone.
async fn send_all(send: &mut h2::SendStream<Bytes>, mut data: Bytes) -> bool {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(n)) if n > 0 => {
                if send.send_data(data.split_to(n.min(data.len())), false).is_err() {
                    return false;
                }
            }
            Some(Ok(_)) => {}
            _ => return false,
        }
    }
    true
}

fn streaming_site() -> StreamingSite {
    let (config, root_pem) = common::test_server_config(&["h2"]);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std.set_nonblocking(true).unwrap();
    let addr = std.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(std).unwrap();
    let site = StreamingSite { addr, root_pem, first_up: Default::default(), client_has_first: Default::default(), reset: Default::default() };
    let (first_up, client_has_first, reset) = (site.first_up.clone(), site.client_has_first.clone(), site.reset.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, first_up, client_has_first, reset) = (acceptor.clone(), first_up.clone(), client_has_first.clone(), reset.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    let (first_up, client_has_first, reset) = (first_up.clone(), client_has_first.clone(), reset.clone());
                    tokio::spawn(async move {
                        let (parts, mut body) = request.into_parts();
                        let head = http::Response::builder().status(200).header("content-type", "application/octet-stream").body(()).unwrap();
                        match parts.uri.path() {
                            "/up" => {
                                let mut got = 0usize;
                                while let Some(Ok(chunk)) = body.data().await {
                                    if got == 0 {
                                        first_up.notify_one();
                                    }
                                    got += chunk.len();
                                    let _ = body.flow_control().release_capacity(chunk.len());
                                }
                                if let Ok(mut send) = respond.send_response(head, false) {
                                    let _ = send.send_data(Bytes::from(got.to_string()), true);
                                }
                            }
                            "/down" => {
                                let Ok(mut send) = respond.send_response(head, false) else { return };
                                let all = Bytes::from(common::noise(DOWN));
                                if !send_all(&mut send, all.slice(..MIB)).await {
                                    return;
                                }
                                // The rest only once the client has the first bytes: a proxy
                                // that held the response until it was whole never gets it.
                                if tokio::time::timeout(Duration::from_secs(20), client_has_first.notified()).await.is_err() {
                                    send.send_reset(h2::Reason::CANCEL);
                                    return;
                                }
                                if send_all(&mut send, all.slice(MIB..)).await {
                                    let _ = send.send_data(Bytes::new(), true);
                                }
                            }
                            _ => {
                                let Ok(mut send) = respond.send_response(head, false) else { return };
                                if !send_all(&mut send, Bytes::from(common::noise(64 * 1024))).await {
                                    reset.notify_one();
                                    return;
                                }
                                if tokio::time::timeout(Duration::from_secs(30), std::future::poll_fn(|cx| send.poll_reset(cx))).await.is_ok_and(|reason| reason.is_ok()) {
                                    reset.notify_one();
                                }
                            }
                        }
                    });
                }
            });
        }
    });
    site
}

/// A client that gives up a request in the middle of its response (STOP_SENDING, as
/// Chrome's stop button sends it): the request to the site is cancelled (its stream is reset
/// there), and the exchange is recorded as cut off by the client.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_the_client_gives_up_is_cancelled_at_the_site_and_recorded_so() {
    let streaming = streaming_site();
    let proxy = h3_proxy(&streaming.root_pem, |_| {}).await;
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;
    let request = http::Request::get(format!("https://localhost:{}/cut", streaming.addr.port())).body(()).unwrap();
    let mut stream = h3.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    let first = tokio::time::timeout(LONG, stream.recv_data()).await.expect("nothing of the response came").unwrap();
    assert!(first.is_some_and(|piece| piece.has_remaining()));
    // Given up: `quinn` sends STOP_SENDING for a stream dropped before its end. (`h3-quinn`'s
    // own `stop_sending` cannot be called after a read: it panics.)
    drop(stream);

    tokio::time::timeout(LONG, streaming.reset.notified()).await.expect("the request to the site was not cancelled: its stream was never reset");
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["incomplete"], true, "{}", entries[0].line);
    let raw = proxy.reader().raw(entries[0].seq).unwrap();
    assert_eq!((raw.outcome.as_str(), raw.status), ("incomplete", 200));
    assert!(raw.notes.iter().any(|note| note.contains("the client cut the exchange off") && note.contains("STOP_SENDING")), "{:?}", raw.notes);
    // The connection goes on.
    let res = h3c::request(&mut h3, "POST", &format!("https://localhost:{}/up", streaming.addr.port()), &[], b"after").await.unwrap();
    assert_eq!((res.status, &res.body[..]), (200, &b"5"[..]));
}

/// Review focus: flow control with large bodies both ways on several streams of one
/// connection. The bodies are many times the proxy's windows: they pass only as the site
/// takes them, nothing stalls, and every byte is the one sent. And nothing is held to be
/// whole first: the site has the first bytes of an upload before the client sends the rest,
/// and the client has the first bytes of a download before the site sends the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_h3_upload_and_download_stream_without_buffering() {
    let streaming = streaming_site();
    let port = streaming.addr.port();
    let proxy = h3_proxy(&streaming.root_pem, |_| {}).await;
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;
    // Up: one MiB, then nothing more until the site has the first bytes.
    let request = http::Request::post(format!("https://localhost:{port}/up")).body(()).unwrap();
    let mut stream = h3.send_request(request).await.unwrap();
    let body = common::noise(4 * MIB);
    for piece in body[..MIB].chunks(64 * 1024) {
        stream.send_data(Bytes::copy_from_slice(piece)).await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(20), streaming.first_up.notified()).await.expect("the site had nothing of the upload while the client held back the rest: it was held");
    for piece in body[MIB..].chunks(64 * 1024) {
        stream.send_data(Bytes::copy_from_slice(piece)).await.unwrap();
    }
    stream.finish().await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    let mut said = Vec::new();
    while let Some(mut piece) = stream.recv_data().await.unwrap() {
        while piece.has_remaining() {
            let chunk = piece.chunk().to_vec();
            piece.advance(chunk.len());
            said.extend_from_slice(&chunk);
        }
    }
    assert_eq!(String::from_utf8_lossy(&said), (4 * MIB).to_string());
    // Down: the client has the first bytes while the site still holds the rest.
    let request = http::Request::get(format!("https://localhost:{port}/down")).body(()).unwrap();
    let mut stream = h3.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    let mut got = 0usize;
    let first = tokio::time::timeout(Duration::from_secs(20), stream.recv_data()).await.expect("the client had nothing of the download while the site held back the rest: it was held");
    got += first.unwrap().map_or(0, |piece| piece.remaining());
    assert!(got > 0 && got < DOWN, "{got}");
    streaming.client_has_first.notify_one();
    while let Some(piece) = tokio::time::timeout(Duration::from_secs(20), stream.recv_data()).await.expect("the download stalled").unwrap() {
        got += piece.remaining();
    }
    assert_eq!(got, DOWN);
    drop(proxy);

    // Several large streams at once, both ways, every byte the one sent.
    let origin = common::origin_tls(&["h2"]);
    let proxy = h3_proxy(&origin.root_pem, |_| {}).await;
    let (_client, _conn, h3) = session(&proxy, "localhost").await;
    let mut streams = Vec::new();
    for n in 0..4usize {
        let body = common::noise(3_000_000 + 1_000 * n);
        let (send, url) = (h3.clone(), format!("https://localhost:{}/echo/{n}", origin.addr.port()));
        streams.push(tokio::spawn(async move {
            let (status, got) = exchange_streaming(send, url, body.clone()).await;
            assert_eq!(status, 200);
            assert!(got == body, "stream {n}: {} of {} bytes came back", got.len(), body.len());
            body.len()
        }));
    }
    let mut sizes = Vec::new();
    for stream in streams {
        sizes.push(tokio::time::timeout(Duration::from_secs(60), stream).await.expect("a stream is stuck").unwrap());
    }
    assert!(sizes.iter().all(|size| *size as u32 > 8 * geist_core::quic::STREAM_WINDOW));
    let entries = proxy.entries(4).await;
    let mut recorded: Vec<(u64, u64)> = entries.iter().map(|e| (e.json["req_bytes"].as_u64().unwrap(), e.json["res_bytes"].as_u64().unwrap())).collect();
    recorded.sort();
    assert_eq!(recorded, sizes.iter().map(|s| (*s as u64, *s as u64)).collect::<Vec<_>>());
    assert!(entries.iter().all(|e| e.json.get("incomplete").is_none() && e.json.get("err").is_none()), "{entries:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn trailers_and_early_hints_survive() {
    let origin = common::origin_tls(&["h2"]);
    let proxy = h3_proxy(&origin.root_pem, |_| {}).await;
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;

    // The site's trailers reach the client, and the record.
    let res = h3c::get(&mut h3, &format!("https://localhost:{}/trailers", origin.addr.port())).await;
    assert_eq!((res.status, &res.body[..]), (200, &b"ok"[..]));
    let trailers = res.trailers.expect("the response's trailers did not reach the client");
    assert_eq!(trailers.get("grpc-status").map(|v| v.as_bytes()), Some(&b"0"[..]));
    // The client's are recorded, and said not to have gone on (the upstream client has no
    // place for them).
    let request = http::Request::post(format!("https://localhost:{}/up", origin.addr.port())).body(()).unwrap();
    let mut stream = h3.send_request(request).await.unwrap();
    stream.send_data(Bytes::from_static(b"body")).await.unwrap();
    let mut sent = http::HeaderMap::new();
    sent.insert("x-checksum", http::HeaderValue::from_static("abc"));
    stream.send_trailers(sent).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    while stream.recv_data().await.unwrap().is_some() {}

    let entries = proxy.entries(2).await;
    let raws: Vec<_> = entries.iter().map(|e| proxy.reader().raw(e.seq).unwrap()).collect();
    let got = raws.iter().find(|r| r.url.ends_with("/trailers")).unwrap();
    assert_eq!(got.res_trailers, vec![Header::new("grpc-status", b"0"), Header::new("grpc-message", b"fine")]);
    let up = raws.iter().find(|r| r.url.ends_with("/up")).unwrap();
    assert_eq!(up.req_trailers, vec![Header::new("x-checksum", b"abc")]);
    assert!(up.notes.iter().any(|n| n.contains("request trailers") && n.contains("not sent on")), "{:?}", up.notes);

    // Early hints: a site's 103 before its answer reaches the client first, and the record
    // says so (over QUIC upstream: the TCP client of the proxy hands no 1xx over).
    let site = h3c::h3_site(false);
    let quic = h3_proxy(&site.root_pem, |cfg| cfg.quic.upstream = H3Upstream::Quic).await;
    let (_client, _conn, mut h3) = session(&quic, "localhost").await;
    let res = h3c::get(&mut h3, &site.url("/hints")).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.informational.len(), 1, "{res:#?}");
    assert_eq!((res.informational[0].0, res.informational[0].1.get("link").map(|v| v.as_bytes())), (103, Some(&b"</style.css>; rel=preload; as=style"[..])));
    let entries = quic.entries(1).await;
    let raw = quic.reader().raw(entries[0].seq).unwrap();
    assert!(raw.notes.iter().any(|n| n.contains("103") && n.contains("link")), "{:?}", raw.notes);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_exchange_is_marked_normalised() {
    let origin = common::origin_tls(&["h2"]);
    let proxy = h3_proxy(&origin.root_pem, |_| {}).await;
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;
    let url = format!("https://localhost:{}/fields", origin.addr.port());
    let headers = [("x-first", "1"), ("user-agent", h3c::CHROME_UA), ("x-multi", "a"), ("accept", "*/*"), ("x-multi", "b")];
    let res = h3c::request(&mut h3, "GET", &url, &headers, b"").await.unwrap();
    assert_eq!(res.status, 200);

    let entries = proxy.entries(1).await;
    let raw = proxy.reader().raw(entries[0].seq).unwrap();
    // The order is the one `h3` hands over, not necessarily the client's, and the record
    // says so. Every field the client sent is there, a name as often as it was sent, after
    // the pseudo-headers.
    assert!(raw.req_headers_normalised);
    let pseudo: Vec<&str> = raw.req_headers.iter().take_while(|h| h.name.starts_with(':')).map(|h| h.name.as_str()).collect();
    assert_eq!(pseudo, [":method", ":scheme", ":authority", ":path"]);
    let mut got: Vec<(String, Vec<u8>)> = raw.req_headers.iter().filter(|h| !h.name.starts_with(':')).map(|h| (h.name.clone(), h.value.clone())).collect();
    let mut sent: Vec<(String, Vec<u8>)> = headers.iter().map(|(n, v)| (n.to_string(), v.as_bytes().to_vec())).collect();
    got.sort();
    sent.sort();
    assert_eq!(got, sent);
    let txt = proxy.reader().detail(entries[0].seq).unwrap();
    assert!(txt.contains("HTTP/3"), "{txt}");
}

/// An HTTP/3 request may carry its cookie in several field lines; a site that takes it in
/// HTTP/1.1 gets them joined into one with "; " (RFC 9114 4.2.1), as HTTP/1.1 has a request
/// carry one Cookie field. The record keeps the lines as the client sent them, and says they
/// were joined.
#[tokio::test(flavor = "multi_thread")]
async fn cookie_lines_are_joined_for_a_site_that_takes_http_1_1() {
    let origin = common::origin_tls(&["http/1.1"]);
    let proxy = h3_proxy(&origin.root_pem, |_| {}).await;
    let (_client, _conn, mut h3) = session(&proxy, "localhost").await;
    let url = format!("https://localhost:{}/cookies", origin.addr.port());
    let res = h3c::request(&mut h3, "GET", &url, &[("cookie", "a=1"), ("user-agent", h3c::CHROME_UA), ("cookie", "b=2")], b"").await.unwrap();
    assert_eq!(res.status, 200);
    let seen = origin.seen();
    assert_eq!(seen[0].version, "HTTP/1.1");
    let cookies: Vec<String> = seen[0].lines().into_iter().filter(|line| line.to_ascii_lowercase().starts_with("cookie:")).collect();
    assert_eq!(cookies, ["cookie: a=1; b=2"], "{:?}", seen[0].lines());

    let entries = proxy.entries(1).await;
    let raw = proxy.reader().raw(entries[0].seq).unwrap();
    let recorded: Vec<&[u8]> = raw.req_headers.iter().filter(|h| h.name == "cookie").map(|h| &h.value[..]).collect();
    assert_eq!(recorded, [&b"a=1"[..], &b"b=2"[..]]);
    assert!(raw.notes.iter().any(|note| note.contains("cookie") && note.contains("joined")), "{:?}", raw.notes);
}

/// Over QUIC the proxy keeps a connection per site, 64 of them before it lets the one
/// unused longest go; but never one that still carries a response. With 65 sites answering
/// at once, a 65th connection is opened beside the others (the exchange says so), and every
/// response comes whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_quic_site_connection_that_carries_a_response_is_never_let_go() {
    let sites: Vec<h3c::H3Site> = (0..65).map(|_| h3c::h3_site(false)).collect();
    let roots: String = sites.iter().map(|site| site.root_pem.as_str()).collect();
    let proxy = h3_proxy(&roots, |cfg| cfg.quic.upstream = H3Upstream::Quic).await;
    let (_client, _conn, h3) = session(&proxy, "localhost").await;
    let (first_came, mut firsts) = tokio::sync::mpsc::channel(65);
    let mut answers = Vec::new();
    for site in &sites {
        // By address: a name would have the QUIC client try ::1 first, a quarter of a
        // second for each of 65 sites.
        let (mut send, url, first_came) = (h3.clone(), format!("https://127.0.0.1:{}/held", site.addr.port()), first_came.clone());
        answers.push(tokio::spawn(async move {
            let mut stream = send.send_request(http::Request::get(url).body(()).unwrap()).await.map_err(|e| e.to_string())?;
            stream.finish().await.map_err(|e| e.to_string())?;
            stream.recv_response().await.map_err(|e| e.to_string())?;
            let mut got = Vec::new();
            while let Some(mut piece) = stream.recv_data().await.map_err(|e| e.to_string())? {
                let first = got.is_empty();
                while piece.has_remaining() {
                    let chunk = piece.chunk().to_vec();
                    piece.advance(chunk.len());
                    got.extend_from_slice(&chunk);
                }
                if first {
                    let _ = first_came.send(()).await;
                }
            }
            Ok::<Vec<u8>, String>(got)
        }));
        // One after the other: each site's connection is made before the next one's.
        tokio::time::timeout(LONG, firsts.recv()).await.expect("a held response did not begin");
    }
    for site in &sites {
        site.release();
    }
    for (n, answer) in answers.into_iter().enumerate() {
        let got = tokio::time::timeout(LONG, answer).await.expect("a response did not end").unwrap();
        assert_eq!(got.as_deref().map(|got| String::from_utf8_lossy(got).into_owned()), Ok("first and the rest".to_string()), "site {n}'s response was cut");
    }
    let entries = proxy.entries(65).await;
    let notes: Vec<String> = entries.iter().flat_map(|e| proxy.reader().raw(e.seq).unwrap().notes).collect();
    assert!(notes.iter().any(|note| note.contains("64") && note.contains("carries a response")), "{notes:?}");
}
