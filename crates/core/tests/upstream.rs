//! The site-facing side: what `Upstream` puts on the wire, seen by local origins.

mod common;

use std::time::Duration;

use futures_util::StreamExt;
use geist_core::http1::Header;
use geist_core::upstream::{
    BodyStream, DEFAULT_PROFILE, HttpVersion, Identity, Upstream, UpstreamConfig, UpstreamRequest, UpstreamResponse, body_from,
};

fn config() -> UpstreamConfig {
    UpstreamConfig {
        identity: Identity::Profile(DEFAULT_PROFILE.to_string()),
        proxy: None,
        extra_roots_pem: None,
        connect_timeout: Duration::from_secs(5),
        client_certs: Vec::new(),
    }
}

fn upstream() -> Upstream {
    Upstream::new(&config()).unwrap()
}

fn trusting(origin: &common::TlsOrigin) -> Upstream {
    Upstream::new(&UpstreamConfig { extra_roots_pem: Some(origin.root_pem.clone()), ..config() }).unwrap()
}

fn request(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&'static [u8]>) -> UpstreamRequest {
    UpstreamRequest {
        method: method.to_string(),
        url: url.to_string(),
        version: HttpVersion::H1,
        headers: headers.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect(),
        body: body.map(body_from),
        allow_local: true,
        connect_to: None,
        identity: None,
    }
}

async fn collect(mut body: BodyStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.next().await {
        out.extend_from_slice(&chunk.unwrap());
    }
    out
}

async fn ok(upstream: &Upstream, req: UpstreamRequest) -> UpstreamResponse {
    tokio::time::timeout(Duration::from_secs(20), upstream.send(req)).await.expect("no answer in 20 s").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn forwards_headers_in_client_order_and_case() {
    let origin = common::origin_raw_h1();
    let host = origin.authority();

    // A head as a client writes one: Host first, the length where the client put it.
    let headers = [("Host", host.as_str()), ("X-b", "2"), ("aCCept", "*/*"), ("Content-Length", "3"), ("x-A", "1")];
    let res = ok(&upstream(), request("POST", &origin.url("/a?b=1"), &headers, Some(b"abc"))).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.version, HttpVersion::H1);
    assert_eq!(res.reordered, None);
    assert_eq!(collect(res.body).await, b"ok");

    let seen = origin.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, b"abc");
    assert_eq!(
        String::from_utf8_lossy(&seen[0].head),
        format!("POST /a?b=1 HTTP/1.1\r\nHost: {host}\r\nX-b: 2\r\naCCept: */*\r\nContent-Length: 3\r\nx-A: 1\r\n\r\n")
    );

    // The three alone: still in that order and spelling, Host there once, the length there.
    let headers = [("X-b", "2"), ("aCCept", "*/*"), ("x-A", "1"), ("content-length", "3")];
    ok(&upstream(), request("POST", &origin.url("/"), &headers, Some(b"abc"))).await;
    let lines = origin.seen()[1].lines();
    let at = |line: &str| lines.iter().position(|l| l == line).unwrap_or_else(|| panic!("no line {line:?} in {lines:?}"));
    assert!(at("X-b: 2") < at("aCCept: */*") && at("aCCept: */*") < at("x-A: 1"), "{lines:?}");
    assert_eq!(lines.iter().filter(|l| l.to_ascii_lowercase().starts_with("host:")).count(), 1, "{lines:?}");
    assert_eq!(lines.iter().filter(|l| l.to_ascii_lowercase() == "content-length: 3").count(), 1, "{lines:?}");
    assert_eq!(origin.seen()[1].body, b"abc");
}

#[tokio::test(flavor = "multi_thread")]
async fn body_without_a_length_is_sent_chunked_and_arrives_whole() {
    let origin = common::origin_raw_h1();
    let host = origin.authority();
    let body: BodyStream = Box::pin(futures_util::stream::iter([Ok("ab".into()), Ok("cde".into())]));
    let mut req = request("POST", &origin.url("/"), &[("Host", host.as_str()), ("X-A", "1")], None);
    req.body = Some(body);
    ok(&upstream(), req).await;
    let seen = origin.seen();
    assert_eq!(seen[0].body, b"abcde");
    assert_eq!(seen[0].header("transfer-encoding"), Some(&b"chunked"[..]));
    assert_eq!(seen[0].header("content-length"), None);
    assert_eq!(seen[0].lines()[..2], [format!("Host: {host}"), "X-A: 1".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn adds_no_headers_of_its_own() {
    let origin = common::origin_raw_h1();
    let host = origin.authority();
    ok(&upstream(), request("GET", &origin.url("/"), &[("Host", host.as_str()), ("X-Only", "1")], None)).await;
    let seen = origin.seen();
    assert_eq!(seen[0].lines(), [format!("Host: {host}"), "X-Only: 1".to_string()]);
    for name in ["user-agent", "accept", "accept-encoding", "sec-ch-ua"] {
        assert_eq!(seen[0].header(name), None, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn hop_by_hop_headers_are_not_forwarded() {
    let origin = common::origin_raw_h1();
    let host = origin.authority();
    let headers = [
        ("Host", host.as_str()),
        ("Proxy-Connection", "keep-alive"),
        ("proxy-authorization", "Basic eDp5"),
        ("Connection", "keep-alive"),
        ("Keep-Alive", "timeout=5"),
        ("TE", "trailers"),
        ("Upgrade", "websocket"),
        ("Transfer-Encoding", "chunked"),
        ("X-Kept", "1"),
    ];
    let res = ok(&upstream(), request("GET", &origin.url("/"), &headers, None)).await;
    assert_eq!(res.reordered, None);
    assert_eq!(origin.seen()[0].lines(), [format!("Host: {host}"), "X-Kept: 1".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn does_not_follow_redirects() {
    let origin = common::origin_raw_h1();
    origin.respond_with(format!("HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n", origin.url("/next")));
    let res = ok(&upstream(), request("GET", &origin.url("/"), &[], None)).await;
    assert_eq!(res.status, 302);
    let location = res.headers.iter().find(|h| h.name.eq_ignore_ascii_case("location")).unwrap();
    assert_eq!(location.value, origin.url("/next").as_bytes());
    assert_eq!(collect(res.body).await, b"");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(origin.seen().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn does_not_decompress() {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(b"{\"hello\":\"world\"}").unwrap();
    let packed = enc.finish().unwrap();

    let origin = common::origin_raw_h1();
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", packed.len()).into_bytes();
    response.extend_from_slice(&packed);
    origin.respond_with(response);

    let res = ok(&upstream(), request("GET", &origin.url("/"), &[("Accept-Encoding", "gzip")], None)).await;
    let get = |name: &str| res.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.clone());
    assert_eq!(get("content-encoding"), Some(b"gzip".to_vec()));
    assert_eq!(get("content-length"), Some(packed.len().to_string().into_bytes()));
    assert_eq!(collect(res.body).await, packed);
}

#[tokio::test(flavor = "multi_thread")]
async fn forces_the_clients_http_version() {
    let both = common::origin_tls(&["h2", "http/1.1"]);
    let upstream = trusting(&both);

    let res = ok(&upstream, request("GET", &both.url("/one"), &[("X-A", "1")], None)).await;
    assert_eq!((res.status, res.version), (200, HttpVersion::H1));
    assert_eq!(collect(res.body).await, b"ok");
    assert_eq!(both.seen()[0].version, "HTTP/1.1");

    let mut req = request("POST", &both.url("/two"), &[("x-a", "1"), ("content-length", "3")], Some(b"abc"));
    req.version = HttpVersion::H2;
    let res = ok(&upstream, req).await;
    assert_eq!((res.status, res.version), (200, HttpVersion::H2));
    assert_eq!(collect(res.body).await, b"ok");
    let seen = both.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!((seen[1].version.as_str(), seen[1].target.as_str(), &seen[1].body[..]), ("HTTP/2.0", "/two", &b"abc"[..]));
    // Over HTTP/2 too the profile adds no headers of its own.
    let names: Vec<&str> = seen[1].headers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["x-a", "content-length"]);

    // The site does not speak the client's version: an error, never a translated request.
    let h1_only = common::origin_tls(&["http/1.1"]);
    let mut req = request("GET", &h1_only.url("/"), &[], None);
    req.version = HttpVersion::H2;
    let got = tokio::time::timeout(Duration::from_secs(20), trusting(&h1_only).send(req)).await.unwrap();
    assert!(got.is_err(), "an HTTP/2 request reached an HTTP/1-only site");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(h1_only.seen().is_empty());
}

/// What the tests above hold the fixed profile to holds whichever identity is asked for:
/// the mirror (which is the default; a request that comes without a client's hello, as
/// these do, then goes out without emulation), no emulation, a profile.
#[tokio::test(flavor = "multi_thread")]
async fn in_every_mode_the_request_is_the_clients_and_nothing_is_added_or_translated() {
    for identity in [Identity::Mirror, Identity::Plain, Identity::Profile("firefox_151".to_string())] {
        let both = common::origin_tls(&["h2", "http/1.1"]);
        let h1_only = common::origin_tls(&["http/1.1"]);
        let plain = common::origin_raw_h1();
        let upstream = |origin: &common::TlsOrigin| Upstream::new(&UpstreamConfig { identity: identity.clone(), extra_roots_pem: Some(origin.root_pem.clone()), ..config() }).unwrap();

        // HTTP/1 without TLS: order, spelling, the body, and not one line more.
        let host = plain.authority();
        let headers = [("Host", host.as_str()), ("X-b", "2"), ("aCCept", "*/*"), ("Content-Length", "3"), ("x-A", "1"), ("Connection", "keep-alive")];
        let res = ok(&upstream(&both), request("POST", &plain.url("/a?b=1"), &headers, Some(b"abc"))).await;
        assert_eq!((res.status, res.version, &res.reordered), (200, HttpVersion::H1, &None), "{identity:?}");
        assert_eq!(
            String::from_utf8_lossy(&plain.seen()[0].head),
            format!("POST /a?b=1 HTTP/1.1\r\nHost: {host}\r\nX-b: 2\r\naCCept: */*\r\nContent-Length: 3\r\nx-A: 1\r\n\r\n"),
            "{identity:?}"
        );
        // A redirect is the client's to follow.
        plain.respond_with(format!("HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n", plain.url("/next")));
        assert_eq!(ok(&upstream(&both), request("GET", &plain.url("/"), &[], None)).await.status, 302, "{identity:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(plain.seen().len(), 2, "{identity:?}");

        // Over TLS: the client's version on both, and no header of a profile's.
        let one = upstream(&both);
        let res = ok(&one, request("GET", &both.url("/one"), &[("X-A", "1")], None)).await;
        assert_eq!((res.status, res.version), (200, HttpVersion::H1), "{identity:?}");
        let mut req = request("POST", &both.url("/two"), &[("x-a", "1"), ("content-length", "3")], Some(b"abc"));
        req.version = HttpVersion::H2;
        let res = ok(&one, req).await;
        assert_eq!((res.status, res.version), (200, HttpVersion::H2), "{identity:?}");
        let seen = both.seen();
        assert_eq!((seen[0].version.as_str(), seen[1].version.as_str(), &seen[1].body[..]), ("HTTP/1.1", "HTTP/2.0", &b"abc"[..]), "{identity:?}");
        assert_eq!(seen[1].headers.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["x-a", "content-length"], "{identity:?}");
        assert_eq!(seen[0].header("user-agent"), None, "{identity:?}");

        // A site that does not speak the client's version: an error, and nothing sent.
        let mut req = request("GET", &h1_only.url("/"), &[], None);
        req.version = HttpVersion::H2;
        let got = tokio::time::timeout(Duration::from_secs(20), upstream(&h1_only).send(req)).await.unwrap();
        assert!(got.is_err(), "{identity:?}: an HTTP/2 request reached an HTTP/1-only site");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(h1_only.seen().is_empty(), "{identity:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_origin_is_an_error() {
    let origin = common::origin_tls(&["http/1.1"]);
    let got = tokio::time::timeout(Duration::from_secs(20), upstream().send(request("GET", &origin.url("/"), &[], None))).await.unwrap();
    assert!(got.is_err());
    assert!(origin.seen().is_empty());
}

/// The body of `ignores_environment_proxy`, run in a process of its own because the
/// environment belongs to the whole process. Alone it proves nothing.
#[tokio::test(flavor = "multi_thread")]
async fn env_proxy_child() {
    let origin = common::origin_raw_h1();
    let res = ok(&upstream(), request("GET", &origin.url("/"), &[], None)).await;
    assert_eq!(res.status, 200);
    let tls = common::origin_tls(&["http/1.1"]);
    let res = ok(&trusting(&tls), request("GET", &tls.url("/"), &[], None)).await;
    assert_eq!(res.status, 200);
    if std::env::var("GEIST_TEST_EXPECT_ENV_PROXY").is_ok() {
        assert!(std::env::var("HTTP_PROXY").is_ok() && std::env::var("HTTPS_PROXY").is_ok() && std::env::var("ALL_PROXY").is_ok());
    }
}

#[test]
fn ignores_environment_proxy() {
    // A port nothing listens on: bound, read, and closed again.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let dead = format!("http://{dead}");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", "env_proxy_child", "--nocapture"]).env("GEIST_TEST_EXPECT_ENV_PROXY", "1");
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        child.env(name, &dead);
    }
    child.env_remove("NO_PROXY").env_remove("no_proxy");
    let out = child.output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "with proxy variables set, requests failed:\n{text}");
    assert!(text.contains("1 passed"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn uses_the_configured_proxy() {
    let proxy = common::fake_http_proxy();

    // Plain HTTP: the proxy is handed the request itself.
    let origin = common::origin_raw_h1();
    let via = Upstream::new(&UpstreamConfig { proxy: Some(proxy.url()), ..config() }).unwrap();
    let res = ok(&via, request("GET", &origin.url("/plain"), &[("X-A", "1")], None)).await;
    assert_eq!(res.status, 200);
    assert_eq!(proxy.request_lines(), [format!("GET {} HTTP/1.1", origin.url("/plain"))]);
    assert_eq!(origin.seen().len(), 1);
    assert_eq!(origin.seen()[0].target, "/plain");

    // HTTPS: the proxy is asked for a tunnel.
    let tls = common::origin_tls(&["http/1.1"]);
    let via = Upstream::new(&UpstreamConfig { proxy: Some(proxy.url()), extra_roots_pem: Some(tls.root_pem.clone()), ..config() }).unwrap();
    let res = ok(&via, request("GET", &tls.url("/secure"), &[], None)).await;
    assert_eq!(res.status, 200);
    assert_eq!(proxy.request_lines()[1], format!("CONNECT 127.0.0.1:{} HTTP/1.1", tls.addr.port()));
    assert_eq!(tls.seen().len(), 1);
    assert_eq!(tls.seen()[0].target, "/secure");

    // And a proxy that is not there is an error, not a direct connection.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let via = Upstream::new(&UpstreamConfig { proxy: Some(format!("http://{dead}")), ..config() }).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(20), via.send(request("GET", &origin.url("/direct"), &[], None))).await.unwrap();
    assert!(got.is_err());
    assert_eq!(origin.seen().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn non_adjacent_duplicate_headers_are_reported() {
    let origin = common::origin_raw_h1();
    let host = origin.authority();
    let headers = [("Host", host.as_str()), ("Cookie", "a"), ("X", "y"), ("Cookie", "b")];
    let res = ok(&upstream(), request("GET", &origin.url("/"), &headers, None)).await;
    let why = res.reordered.expect("the head sent differs from the client's and nothing says so");
    assert!(why.contains("Cookie"), "{why}");
    // What was sent instead: both values, none lost.
    let seen = origin.seen();
    let cookies: Vec<&[u8]> = seen[0].headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("cookie")).map(|(_, v)| v.as_slice()).collect();
    assert_eq!(cookies, [&b"a"[..], b"b"]);

    // Adjacent lines of one name and one spelling are reproduced as they are: nothing to report.
    let headers = [("Host", host.as_str()), ("Cookie", "a"), ("Cookie", "b"), ("X", "y")];
    let res = ok(&upstream(), request("GET", &origin.url("/"), &headers, None)).await;
    assert_eq!(res.reordered, None);
    assert_eq!(origin.seen()[1].lines(), [format!("Host: {host}"), "Cookie: a".into(), "Cookie: b".into(), "X: y".into()]);

    // Adjacent but spelled differently: the second line takes the first's spelling. Reported.
    let headers = [("Host", host.as_str()), ("Cookie", "a"), ("cookie", "b")];
    let res = ok(&upstream(), request("GET", &origin.url("/"), &headers, None)).await;
    assert!(res.reordered.is_some_and(|why| why.contains("Cookie")));
}

#[test]
fn unknown_profile_is_an_error_listing_some_valid_names() {
    let err = Upstream::new(&UpstreamConfig { identity: Identity::Profile("netscape_4".to_string()), ..config() }).err().unwrap().to_string();
    assert!(err.contains("netscape_4"), "{err}");
    assert!(err.contains("chrome_149"), "{err}");
    assert!(err.contains("firefox_"), "{err}");
}

#[test]
fn default_profile_parses() {
    assert_eq!(DEFAULT_PROFILE, "chrome_149");
    let upstream = Upstream::new(&UpstreamConfig { identity: Identity::Profile(DEFAULT_PROFILE.to_string()), ..config() }).unwrap();
    assert_eq!(upstream.label(), "profile:chrome_149");
    // Without being told otherwise each client is mirrored, or not emulated at all.
    assert_eq!(Upstream::new(&UpstreamConfig::default()).unwrap().label(), "mirror");
    assert_eq!(Upstream::new(&UpstreamConfig { identity: Identity::Plain, ..config() }).unwrap().label(), "plain");
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_inbound_and_boringssl_upstream_link_together() {
    // One process, both TLS stacks: rustls (ring) answers the handshake that BoringSSL
    // (inside wreq) starts.
    let origin = common::origin_tls(&["h2", "http/1.1"]);
    let res = ok(&trusting(&origin), request("GET", &origin.url("/"), &[], None)).await;
    assert_eq!(res.status, 200);
    assert_eq!(collect(res.body).await, b"ok");
    assert_eq!(origin.handshakes(), 1);
}
