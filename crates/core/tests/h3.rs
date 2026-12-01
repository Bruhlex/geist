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

/// Review focus: flow control with large bodies both ways on several streams of one
/// connection. The bodies are many times the proxy's windows: they pass only as the site
/// takes them, nothing stalls, and every byte is the one sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_h3_upload_and_download_stream_without_buffering() {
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
