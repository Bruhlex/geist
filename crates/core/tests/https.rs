//! `CONNECT`, TLS termination under the proxy's CA, the ALPN probe, passthrough and what
//! happens to things that are not TLS.

mod common;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use common::{connect_through, origin_raw_h1, origin_tls, proxied_client, read_response, start_proxy, tls_connect};

fn proxy_url(proxy: &common::TestProxy) -> String {
    format!("http://{}", proxy.addr)
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn intercepts_https_and_records_it() {
    let origin = origin_tls(&["h2", "http/1.1"]);
    origin.respond_with(&b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nfrom origin"[..]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;

    // The client trusts the proxy's CA and nothing else: an answer means the certificate
    // it was shown for the origin's name came from that CA.
    let client = proxied_client(&proxy_url(&proxy), &proxy.ca_pem(), false);
    let res = client.get(origin.url("/secret?q=1")).header("X-Test", "1").send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.bytes().await.unwrap(), &b"from origin"[..]);

    let seen = origin.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].version.as_str(), seen[0].target.as_str()), ("HTTP/1.1", "/secret?q=1"));
    assert_eq!(seen[0].header("x-test"), Some(&b"1"[..]));

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["kind"], "http");
    assert_eq!(line["url"], origin.url("/secret?q=1").as_str());
    assert!(line["url"].as_str().unwrap().starts_with("https://"));
    assert_eq!(line["status"], 200);
    assert_eq!(line["proto"], "HTTP/1.1");
    assert_eq!(line["res_bytes"], 11);

    // A client that does not trust the proxy's CA is not served, and that is recorded.
    let stranger = proxied_client(&proxy_url(&proxy), &origin.root_pem, false);
    assert!(stranger.get(origin.url("/")).send().await.is_err());
    let entries = proxy.entries(2).await;
    assert_eq!(entries[1].kind, "tunnel");
    assert!(entries[1].json["reason"].as_str().unwrap().starts_with("tls handshake failed"), "{}", entries[1].line);
    assert_eq!(origin.seen().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_header_order_and_case_reach_the_record_over_tls() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let authority = origin.authority();

    let tcp = connect_through(proxy.addr, &authority).await;
    let mut tls = BufReader::new(tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap());
    let head = format!("GET /p HTTP/1.1\r\nhOsT: {authority}\r\nX-b: 2\r\nsec-CH-ua: \"x\"\r\naCCept: */*\r\nx-A: 1\r\n\r\n");
    tls.write_all(head.as_bytes()).await.unwrap();
    let res = read_response(&mut tls, "GET").await.unwrap();
    assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]), "{}", res.head);

    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    let recorded: Vec<(String, String)> =
        raw.req_headers.iter().map(|h| (h.name.clone(), String::from_utf8_lossy(&h.value).into_owned())).collect();
    let sent = [("hOsT", authority.as_str()), ("X-b", "2"), ("sec-CH-ua", "\"x\""), ("aCCept", "*/*"), ("x-A", "1")];
    assert_eq!(recorded, sent.map(|(n, v)| (n.to_string(), v.to_string())));
    assert!(!raw.req_headers_normalised);
    // And the same head reached the site.
    assert_eq!(String::from_utf8_lossy(&origin.seen()[0].head), head);
}

/// One GET over a hand-made TLS connection through the proxy, trusting only `roots_pem`.
async fn raw_tls_get(proxy: &common::TestProxy, origin: &common::TlsOrigin, roots_pem: &str) -> std::io::Result<common::RawResponse> {
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let mut tls = BufReader::new(tls_connect(tcp, roots_pem, "127.0.0.1", &["http/1.1"]).await?);
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", origin.authority()).as_bytes()).await?;
    let res = read_response(&mut tls, "GET").await?;
    let _ = tls.shutdown().await;
    Ok(res)
}

#[tokio::test(flavor = "multi_thread")]
async fn passthrough_host_is_not_intercepted() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.passthrough = vec!["127.0.0.1".to_string()]).await;

    // Trusting only the origin's root works: the certificate shown is the origin's own.
    let res = raw_tls_get(&proxy, &origin, &origin.root_pem).await.unwrap();
    assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]));

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["kind"], "tunnel", "{line}");
    assert_eq!(line["reason"], "passthrough");
    assert_eq!(line["host"], origin.authority().as_str());
    assert!(line["up_bytes"].as_u64().unwrap() > 0 && line["down_bytes"].as_u64().unwrap() > 0, "{line}");
    // Nothing was read, and the site was not probed either.
    assert_eq!(origin.handshakes(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn focus_limits_interception() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.focus = vec!["other.test".to_string()]).await;
    let res = raw_tls_get(&proxy, &origin, &origin.root_pem).await.unwrap();
    assert_eq!(res.status, 200);
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].kind, "tunnel");
    assert_eq!(entries[0].json["reason"], "passthrough");
    // With the proxy's CA instead, the same client is refused by its own verification.
    assert!(raw_tls_get(&proxy, &origin, &proxy.ca_pem()).await.is_err());
}

/// One GET over TLS through the proxy where the tunnel is asked for by IP address and the
/// site is named only in the ClientHello (`curl --resolve`, SOCKS5 without remote DNS).
async fn get_by_ip_naming(proxy: &common::TestProxy, origin: &common::TlsOrigin, sni: &str, roots_pem: &str) -> std::io::Result<common::RawResponse> {
    let tcp = connect_through(proxy.addr, &origin.authority()).await;
    let mut tls = BufReader::new(tls_connect(tcp, roots_pem, sni, &["http/1.1"]).await?);
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {sni}:{}\r\n\r\n", origin.addr.port()).as_bytes()).await?;
    let res = read_response(&mut tls, "GET").await?;
    let _ = tls.shutdown().await;
    Ok(res)
}

#[tokio::test(flavor = "multi_thread")]
async fn passthrough_by_name_holds_when_the_client_connects_by_ip() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| {
        cfg.passthrough = vec!["localhost".to_string()];
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
    })
    .await;
    // The certificate shown must be the origin's own: the proxy's CA is not trusted here.
    let res = get_by_ip_naming(&proxy, &origin, "localhost", &origin.root_pem).await.expect("the tunnel was read, not passed through");
    assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]));
    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["reason"].as_str()), (Some("tunnel"), Some("passthrough")), "{line}");
    assert!(line["up_bytes"].as_u64().unwrap() > 0 && line["down_bytes"].as_u64().unwrap() > 0, "{line}");
    // Not probed either: the one handshake the site saw is the client's own.
    assert_eq!(origin.handshakes(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn focus_by_name_holds_when_the_client_connects_by_ip() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| {
        cfg.focus = vec!["localhost".to_string()];
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
    })
    .await;
    let res = get_by_ip_naming(&proxy, &origin, "localhost", &proxy.ca_pem()).await.expect("a focus host was not read");
    assert_eq!(res.status, 200);
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].kind, "http", "{}", entries[0].line);
    // A name outside the focus on the same address is passed through.
    let res = get_by_ip_naming(&proxy, &origin, "127.0.0.1", &origin.root_pem).await.unwrap();
    assert_eq!(res.status, 200);
    let entries = proxy.entries(2).await;
    assert_eq!((entries[1].kind.as_str(), entries[1].json["reason"].as_str()), ("tunnel", Some("passthrough")));
}

/// One GET for `https://localhost:port/` over a tunnel asked for by address.
async fn get_localhost_at(proxy: &common::TestProxy, address: &str, port: u16) -> common::RawResponse {
    let tcp = connect_through(proxy.addr, &format!("{address}:{port}")).await;
    let mut tls = BufReader::new(tls_connect(tcp, &proxy.ca_pem(), "localhost", &["http/1.1"]).await.unwrap());
    tls.write_all(format!("GET /who HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes()).await.unwrap();
    let res = read_response(&mut tls, "GET").await.unwrap();
    let _ = tls.shutdown().await;
    res
}

#[tokio::test(flavor = "multi_thread")]
async fn the_request_goes_to_the_address_the_client_connected_to() {
    // `curl --resolve name:port:address`: the client decides where `name` is. Two sites
    // answer to `localhost` on one port, one on each loopback address; the proxy's own
    // resolution of the name can only ever find one of them.
    let (v4, v6) = common::origin_tls_pair(&["http/1.1"]);
    let port = v4.addr.port();
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(format!("{}{}", v4.root_pem, v6.root_pem))).await;

    assert_eq!(get_localhost_at(&proxy, "127.0.0.1", port).await.status, 200);
    assert_eq!((v4.seen().len(), v6.seen().len()), (1, 0), "asked for 127.0.0.1");
    let res = get_localhost_at(&proxy, "[::1]", port).await;
    assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
    assert_eq!((v4.seen().len(), v6.seen().len()), (1, 1), "asked for ::1");
    // The probe went where the request went, too: each site saw two handshakes.
    eventually("the probes closing", || v4.idle_handshakes() == 1 && v6.idle_handshakes() == 1).await;

    let entries = proxy.entries(2).await;
    for entry in &entries {
        assert_eq!(entry.json["url"], format!("https://localhost:{port}/who").as_str());
        assert_eq!(entry.json["status"], 200);
    }
    // Nothing to remark on: what the client asked for is what happened.
    for seq in [1, 2] {
        let notes = proxy.reader().raw(seq).unwrap().notes;
        assert!(!notes.iter().any(|n| n.contains("client connected to")), "{notes:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn through_an_upstream_proxy_the_clients_address_cannot_be_kept_and_the_record_says_so() {
    let origin = origin_tls(&["http/1.1"]);
    let upstream_proxy = common::fake_http_proxy();
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.upstream.proxy = Some(upstream_proxy.url());
    })
    .await;
    let port = origin.addr.port();
    assert_eq!(get_localhost_at(&proxy, "127.0.0.1", port).await.status, 200);
    proxy.entries(1).await;
    let notes = proxy.reader().raw(1).unwrap().notes;
    let note = notes.iter().find(|n| n.contains("client connected to")).unwrap_or_else(|| panic!("no note: {notes:?}"));
    assert!(note.contains(&format!("127.0.0.1:{port}")) && note.contains("upstream proxy"), "{note}");
    // The request itself was asked of the upstream proxy by name.
    assert!(upstream_proxy.request_lines().contains(&format!("CONNECT localhost:{port} HTTP/1.1")), "{:?}", upstream_proxy.request_lines());
}

#[tokio::test(flavor = "multi_thread")]
async fn alpn_offered_to_client_follows_site() {
    let h1_site = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(h1_site.root_pem.clone())).await;
    let tcp = connect_through(proxy.addr, &h1_site.authority()).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2", "http/1.1"]).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    // A client that speaks only HTTP/2 is not handed a protocol the site does not speak.
    let tcp = connect_through(proxy.addr, &h1_site.authority()).await;
    assert!(tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["h2"]).await.is_err());
    assert!(h1_site.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_result_is_cached() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    for _ in 0..2 {
        let res = raw_tls_get(&proxy, &origin, &proxy.ca_pem()).await.unwrap();
        assert_eq!(res.status, 200);
    }
    assert_eq!(origin.seen().len(), 2);
    // Two client connections, one probe: a handshake that closed without a request.
    eventually("the probe connection closing", || origin.idle_handshakes() >= 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(origin.idle_handshakes(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_goes_through_upstream_proxy() {
    let origin = origin_tls(&["http/1.1"]);
    let upstream_proxy = common::fake_http_proxy();
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.upstream.proxy = Some(upstream_proxy.url());
    })
    .await;
    let res = raw_tls_get(&proxy, &origin, &proxy.ca_pem()).await.unwrap();
    assert_eq!(res.status, 200);
    eventually("the probe connection closing", || origin.idle_handshakes() == 1).await;

    // Every connection the site saw was asked of the upstream proxy: the probe and the request.
    let connects = upstream_proxy.request_lines();
    let wanted = format!("CONNECT {} HTTP/1.1", origin.authority());
    assert!(connects.iter().all(|line| *line == wanted), "{connects:?}");
    assert_eq!(connects.len(), 2, "{connects:?}");
    assert_eq!(origin.connections(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn tunnels_go_through_the_upstream_proxy_too() {
    let origin = origin_tls(&["http/1.1"]);
    let upstream_proxy = common::fake_http_proxy();
    let proxy = start_proxy(|cfg| {
        cfg.passthrough = vec!["127.0.0.1".to_string()];
        cfg.upstream.proxy = Some(upstream_proxy.url());
    })
    .await;
    let res = raw_tls_get(&proxy, &origin, &origin.root_pem).await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(upstream_proxy.request_lines(), [format!("CONNECT {} HTTP/1.1", origin.authority())]);
    assert_eq!(origin.connections(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_off_serves_http1_without_probing() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.probe = geist_core::Probe::Off;
    })
    .await;
    let res = raw_tls_get(&proxy, &origin, &proxy.ca_pem()).await.unwrap();
    assert_eq!(res.status, 200);
    proxy.entries(1).await;
    assert_eq!(origin.handshakes(), 1);
    assert_eq!(origin.idle_handshakes(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_then_garbage_is_tunnelled_or_closed_not_a_crash() {
    let site = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;

    let mut tcp = connect_through(proxy.addr, &site.authority()).await;
    tcp.write_all(&[0x00, 0xff, 0x13, 0x37, 0x00, 0x01, 0x02, 0x03, b'\r', b'\n', b'\r', b'\n']).await.unwrap();
    // The site (an HTTP server) answers the garbage its own way; all that matters here is
    // that the bytes went to it untouched and the connection ends.
    let answer = common::read_to_close(&mut tcp).await;
    assert!(answer.starts_with(b"HTTP/1.1 400"), "{}", String::from_utf8_lossy(&answer));
    drop(tcp);

    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["reason"].as_str()), (Some("tunnel"), Some("not tls")), "{line}");
    assert_eq!(line["up_bytes"], 12);
    assert!(line["down_bytes"].as_u64().unwrap() > 0);

    // The next connection is served as if nothing had happened.
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", site.url("/after"), site.authority());
    let res = common::raw_exchange(proxy.addr, "GET", request.as_bytes()).await;
    assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]));
    proxy.entries(2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_inside_a_tunnel_is_read() {
    let site = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let mut tcp = BufReader::new(connect_through(proxy.addr, &site.authority()).await);
    tcp.write_all(format!("GET /in-tunnel HTTP/1.1\r\nHost: {}\r\n\r\n", site.authority()).as_bytes()).await.unwrap();
    let res = read_response(&mut tcp, "GET").await.unwrap();
    assert_eq!((res.status, res.body.as_slice()), (200, &b"ok"[..]));
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["url"], site.url("/in-tunnel").as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn client_hangup_mid_handshake_is_survived() {
    let origin = origin_tls(&["http/1.1"]);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;

    // The start of a TLS record and then nothing.
    let mut tcp = connect_through(proxy.addr, &origin.authority()).await;
    tcp.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01]).await.unwrap();
    drop(tcp);
    // Gone before a single byte.
    drop(connect_through(proxy.addr, &origin.authority()).await);
    // Gone before the CONNECT head is whole.
    let mut tcp = TcpStream::connect(proxy.addr).await.unwrap();
    tcp.write_all(b"CONNECT 127.0.0.1:1 HTT").await.unwrap();
    drop(tcp);

    let res = raw_tls_get(&proxy, &origin, &proxy.ca_pem()).await.unwrap();
    assert_eq!(res.status, 200);
    let entries = proxy.entries(2).await;
    assert!(entries.iter().any(|e| e.kind == "tunnel" && e.json["reason"].as_str().unwrap().starts_with("tls handshake failed")), "{entries:#?}");
    assert!(entries.iter().any(|e| e.kind == "http" && e.json["status"] == 200));
}

async fn upgrade_round_trip<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(io: IO, request: &str) {
    let mut io = BufReader::new(io);
    io.write_all(request.as_bytes()).await.unwrap();
    let (head, text) = common::read_response_head(&mut io).await.unwrap();
    assert_eq!(head.status, 101, "{text}");
    assert!(text.contains("Upgrade: websocket\r\n"), "the site's head, as it sent it: {text}");
    // From here on the bytes are not HTTP; they go both ways untouched.
    for message in [&b"\x81\x05hello"[..], &b"\x00\xff\x00binary"[..]] {
        io.write_all(message).await.unwrap();
        let mut back = vec![0u8; message.len()];
        tokio::time::timeout(Duration::from_secs(10), io.read_exact(&mut back)).await.expect("no echo").unwrap();
        assert_eq!(back, message);
    }
    let _ = io.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_upgrade_is_tunnelled_opaquely() {
    // Plain, asked of the proxy port in absolute form.
    let site = common::origin_upgrade_echo(false);
    let proxy = start_proxy(|_| {}).await;
    let request = format!(
        "GET http://{0}/chat?room=1 HTTP/1.1\r\nHost: {0}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nProxy-Connection: keep-alive\r\n\r\n",
        site.addr
    );
    upgrade_round_trip(TcpStream::connect(proxy.addr).await.unwrap(), &request).await;
    assert_eq!(
        site.heads(),
        [format!("GET /chat?room=1 HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\n\r\n", site.addr)]
    );
    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!((line["kind"].as_str(), line["status"].as_u64()), (Some("http"), Some(101)), "{line}");
    assert_eq!(line["url"], format!("http://{}/chat?room=1", site.addr).as_str());
    // Not the browser profile: the record must not claim it.
    assert_eq!(line["upstream"], "plain:tcp");
    let raw = proxy.reader().raw(1).unwrap();
    assert!(raw.notes.iter().any(|n| n.contains("not recorded") && n.contains("16 bytes from the client and 16 bytes from the site")), "{:?}", raw.notes);
    // (Added with M3, after the code: the header that is for the proxy is said to have stayed.)
    assert!(raw.notes.iter().any(|n| n.contains("not forwarded") && n.contains("Proxy-Connection")), "{:?}", raw.notes);
    assert_eq!(raw.req_headers.len(), 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_upgrade_over_tls_is_tunnelled_and_says_which_client_made_it() {
    let site = common::origin_upgrade_echo(true);
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(site.root_pem.clone())).await;
    let authority = site.addr.to_string();
    let tcp = connect_through(proxy.addr, &authority).await;
    let tls = tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap();
    let request = format!("GET /ws HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n");
    upgrade_round_trip(tls, &request).await;
    assert_eq!(site.heads(), [request.clone()]);
    let entries = proxy.entries(1).await;
    let line = &entries[0].json;
    assert_eq!(line["status"], 101, "{line}");
    assert_eq!(line["url"], format!("https://{authority}/ws").as_str());
    assert_eq!(line["upstream"], "plain:rustls");
}

#[tokio::test(flavor = "multi_thread")]
async fn upgrade_to_a_site_with_an_untrusted_certificate_fails() {
    let site = common::origin_upgrade_echo(true);
    // The site's root is not given to the proxy.
    let proxy = start_proxy(|_| {}).await;
    let authority = site.addr.to_string();
    let tcp = connect_through(proxy.addr, &authority).await;
    let mut tls = BufReader::new(tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap());
    tls.write_all(format!("GET /ws HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").as_bytes()).await.unwrap();
    let res = read_response(&mut tls, "GET").await.unwrap();
    assert_eq!(res.status, 502, "{}", res.head);
    assert!(site.heads().is_empty());
    let entries = proxy.entries(1).await;
    assert!(entries[0].json.get("err").is_some(), "{}", entries[0].line);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_probe_is_noted_on_the_exchanges_it_left_guessing() {
    // A site whose first connection (the probe's) is cut off and whose later ones work.
    let (config, root_pem) = common::test_server_config(&["http/1.1"]);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut first = true;
        while let Ok((tcp, _)) = listener.accept().await {
            if std::mem::take(&mut first) {
                continue;
            }
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let mut tls = BufReader::new(tls);
                if geist_core::http1::read_request_head(&mut tls).await.is_ok() {
                    let _ = tls.write_all(common::OK_RESPONSE).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    let proxy = start_proxy(|cfg| cfg.upstream.extra_roots_pem = Some(root_pem.clone())).await;
    let tcp = connect_through(proxy.addr, &site.to_string()).await;
    let mut tls = BufReader::new(tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap());
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut tls, "GET").await.unwrap().status, 200);
    proxy.entries(1).await;
    let notes = proxy.reader().raw(1).unwrap().notes;
    assert!(notes.iter().any(|n| n.contains("ALPN probe") && n.contains("failed")), "{notes:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_proxy_the_proxy_cannot_dial_through_is_refused_at_start() {
    for unusable in ["https://127.0.0.1:1", "127.0.0.1:8080", "socks4://127.0.0.1:1", "http://"] {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = common::test_config(tmp.path());
        cfg.upstream.proxy = Some(unusable.to_string());
        let error = geist_core::Proxy::start(cfg).await.err().unwrap_or_else(|| panic!("started with {unusable}")).to_string();
        assert!(error.contains("upstream proxy") && error.contains("http://") && error.contains("socks5://"), "{unusable}: {error}");
        assert!(!tmp.path().join("session").exists(), "{unusable}: a session was left behind");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_record_names_the_upstream_proxy_and_not_its_password() {
    let origin = origin_tls(&["http/1.1"]);
    let upstream_proxy = common::fake_http_proxy();
    let with_password = format!("http://someone:s3cret@{}", upstream_proxy.addr);
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.upstream.proxy = Some(with_password.clone());
        cfg.passthrough = vec!["localhost".to_string()];
    })
    .await;
    let via = format!("http://{}", upstream_proxy.addr);
    assert_eq!(proxy.running().upstream_label(), format!("mirror via {via}"));

    // An exchange that was read, and a tunnel that was not.
    assert_eq!(raw_tls_get(&proxy, &origin, &proxy.ca_pem()).await.unwrap().status, 200);
    let tcp = connect_through(proxy.addr, &format!("localhost:{}", origin.addr.port())).await;
    drop(tls_connect(tcp, &origin.root_pem, "localhost", &["http/1.1"]).await.unwrap());
    let entries = proxy.entries(2).await;
    assert_eq!(entries[0].json["upstream"], format!("mirror via {via}").as_str());
    assert_eq!((entries[1].kind.as_str(), entries[1].json["via"].as_str()), ("tunnel", Some(via.as_str())), "{}", entries[1].line);
    assert!(proxy.reader().detail(1).unwrap().contains(&format!("upstream mirror via {via}")));

    // Nowhere in the session.
    for file in ["index.jsonl", "raw/000001.json", "http/000001.txt"] {
        let text = std::fs::read_to_string(proxy.session_dir().join(file)).unwrap();
        assert!(!text.contains("s3cret") && !text.contains("someone"), "{file}: {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_that_fails_at_the_ca_leaves_no_session_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = common::test_config(tmp.path());
    // A CA directory that cannot be made: its parent is a file. This is found out last,
    // when the session has been begun.
    std::fs::write(tmp.path().join("file"), b"").unwrap();
    cfg.ca_dir = tmp.path().join("file").join("ca");
    assert!(geist_core::Proxy::start(cfg).await.is_err());
    assert!(!tmp.path().join("session").exists(), "left behind: {:?}", std::fs::read_dir(tmp.path().join("session")).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>());
}
