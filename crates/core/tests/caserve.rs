//! The certificate for phones: the page and the files `ca serve` hands out, and the same
//! under `http://geist.proxy/` through the proxy. Loopback only; nothing here is trusted
//! anywhere, and the key never leaves the temporary directory.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use geist_core::{Ca, caserve};

use common::{connect_through, raw_exchange, read_response, start_proxy};

fn new_ca() -> (tempfile::TempDir, Arc<Ca>) {
    let tmp = tempfile::tempdir().unwrap();
    let ca = Arc::new(Ca::load_or_create(tmp.path()).unwrap());
    (tmp, ca)
}

/// The DER inside a PEM block.
fn pem_der(pem: &str) -> Vec<u8> {
    let b64: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD.decode(b64).unwrap()
}

async fn get(addr: SocketAddr, path: &str) -> common::RawResponse {
    raw_exchange(addr, "GET", format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes()).await
}

/// Everything the server sends for `request`, head and body, until it closes.
async fn everything(addr: SocketAddr, request: &str) -> Vec<u8> {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut all = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(20), tcp.read_to_end(&mut all)).await.expect("the server neither answers nor closes").unwrap();
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_the_certificate_as_pem_and_as_a_profile() {
    let (_tmp, ca) = new_ca();
    let server = caserve::serve("127.0.0.1:0".parse().unwrap(), ca.clone()).await.unwrap();
    let addr = server.addr();
    assert!(addr.ip().is_loopback());
    let der = pem_der(ca.cert_pem());

    let pem = get(addr, "/geist-ca.pem").await;
    assert_eq!(pem.status, 200, "{}", pem.head);
    assert_eq!(pem.body, ca.cert_pem().as_bytes());
    assert_eq!(pem.header("content-type").as_deref(), Some("application/x-pem-file"));

    // DER: what Android installs.
    let cer = get(addr, "/geist-ca.cer").await;
    assert_eq!(cer.status, 200, "{}", cer.head);
    assert_eq!(cer.body, der);
    assert_eq!(cer.header("content-type").as_deref(), Some("application/x-x509-ca-cert"));

    // The profile iOS installs: a property list with the certificate in it as a root.
    let profile = get(addr, "/geist-ca.mobileconfig").await;
    assert_eq!(profile.status, 200, "{}", profile.head);
    assert_eq!(profile.header("content-type").as_deref(), Some("application/x-apple-aspen-config"));
    assert_eq!(profile.body, caserve::mobileconfig(&ca));
    let text = String::from_utf8(profile.body).unwrap();
    assert!(text.starts_with("<?xml") && text.contains("<plist version=\"1.0\">"), "{text}");
    assert!(text.contains("<string>com.apple.security.root</string>") && text.contains("<string>Configuration</string>"), "{text}");
    let data = text.split("<data>").nth(1).and_then(|rest| rest.split("</data>").next()).expect("no <data>");
    let data: String = data.split_whitespace().collect();
    assert_eq!(base64::engine::general_purpose::STANDARD.decode(data).unwrap(), der);
    assert!(text.contains(&format!("<string>{}</string>", ca.common_name())), "{text}");
    // The same profile every time: a phone that has it sees an update, not a second one.
    assert_eq!(caserve::mobileconfig(&ca), caserve::mobileconfig(&ca));

    // The page: where the files are, and the steps people miss.
    let page = get(addr, "/").await;
    assert_eq!(page.status, 200, "{}", page.head);
    assert_eq!(page.header("content-type").as_deref(), Some("text/html; charset=utf-8"));
    let html = String::from_utf8(page.body).unwrap();
    assert_eq!(html, caserve::page(&ca, None));
    for route in ["/geist-ca.pem", "/geist-ca.cer", "/geist-ca.mobileconfig"] {
        assert!(html.contains(&format!("href=\"{route}\"")), "{route} is not linked: {html}");
    }
    assert!(html.contains(ca.common_name()), "{html}");
    // iOS: the profile, then full trust, which is a second switch somewhere else.
    assert!(html.contains("Certificate Trust Settings") && html.contains("General") && html.contains("About"), "{html}");
    // Android: apps only trust user certificates when built to.
    assert!(html.contains("Android") && html.contains("user certificates"), "{html}");
    assert!(html.contains("macOS") && html.contains("geist ca install"), "{html}");

    // HEAD has the head alone; anything else is not there or not allowed.
    let head = raw_exchange(addr, "HEAD", format!("HEAD /geist-ca.pem HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes()).await;
    assert_eq!((head.status, head.body.len()), (200, 0), "{}", head.head);
    assert_eq!(head.header("content-length"), Some(ca.cert_pem().len().to_string()));
    assert_eq!(get(addr, "/ca.key").await.status, 404);
    assert_eq!(get(addr, "/geist-ca.pem/..").await.status, 404);
    let post = raw_exchange(addr, "POST", format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await;
    assert_eq!(post.status, 405, "{}", post.head);

    server.stop().await;
    assert!(TcpStream::connect(addr).await.is_err(), "the port is still open after stop");
}

#[tokio::test(flavor = "multi_thread")]
async fn never_serves_the_private_key() {
    // The proxy's own CA, so that the same key is asked for both ways: from `ca serve` and
    // under the magic host.
    let proxy = start_proxy(|_| {}).await;
    let ca_dir = proxy.tmp.path().join("ca");
    let ca = Arc::new(Ca::load_or_create(&ca_dir).unwrap());
    let server = caserve::serve("127.0.0.1:0".parse().unwrap(), ca.clone()).await.unwrap();

    let key_pem = std::fs::read_to_string(ca_dir.join("ca.key")).unwrap();
    assert!(key_pem.contains("PRIVATE KEY"), "the test does not know this key file");
    let key_der = pem_der(&key_pem);
    let key_b64: String = key_pem.lines().filter(|line| !line.starts_with("-----")).collect();
    assert!(key_der.len() > 64 && key_b64.len() > 64);
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|window| window == needle);

    // Every route there is, and what somebody after the key would try.
    let mut paths: Vec<String> = caserve::ROUTES.iter().map(|route| route.to_string()).collect();
    assert!(paths.len() >= 4, "{paths:?}");
    for guess in [
        "/ca.key", "/ca.pem", "/geist-ca.key", "/geist-ca.p12", "/geist-ca.pfx", "/key", "/../ca.key", "/%2e%2e/ca.key",
        "/geist-ca.pem?key=1", "/geist-ca.pem/../ca.key", "//ca.key", "/.", "/index.html", "/favicon.ico",
    ] {
        paths.push(guess.to_string());
    }
    let ca_key_path = ca_dir.join("ca.key");
    paths.push(ca_key_path.to_str().unwrap().to_string());
    paths.push(format!("/{}", ca_key_path.to_str().unwrap()));

    let mut answers = 0;
    for path in &paths {
        for method in ["GET", "HEAD", "POST"] {
            let direct = everything(server.addr(), &format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")).await;
            let magic = everything(proxy.addr, &format!("{method} http://geist.proxy{path} HTTP/1.1\r\nHost: geist.proxy\r\nContent-Length: 0\r\n\r\n")).await;
            for (way, all) in [("ca serve", &direct), ("the magic host", &magic)] {
                assert!(all.starts_with(b"HTTP/1.1 "), "{method} {path} via {way}: {:?}", String::from_utf8_lossy(all));
                answers += 1;
                // The whole answer, head and body, as bytes and with its white space taken
                // out (base64 in a PEM file or a profile is wrapped).
                let squeezed: Vec<u8> = all.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
                let leaked = contains(all, b"PRIVATE KEY")
                    || contains(all, key_pem.as_bytes())
                    || contains(all, &key_der)
                    || contains(&squeezed, key_b64.as_bytes())
                    // The key's DER, encoded once more as a profile or a URL-safe string would.
                    || contains(&squeezed, base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&key_der).as_bytes())
                    || contains(&squeezed, key_der.iter().map(|b| format!("{b:02x}")).collect::<String>().as_bytes());
                assert!(!leaked, "{method} {path} via {way} hands out the CA's private key");
            }
        }
    }
    assert_eq!(answers, paths.len() * 3 * 2);
    // The search can find something: the certificate, which is public, is found this way.
    let cert = everything(server.addr(), "GET /geist-ca.cer HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(contains(&cert, &pem_der(ca.cert_pem())));
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_magic_host_through_the_proxy_gives_the_same_page() {
    let proxy = start_proxy(|_| {}).await;
    let ca = proxy.running().ca();
    assert_eq!(caserve::MAGIC_HOST, "geist.proxy");

    // As a browser or a phone set to use the proxy asks: an absolute URL on the HTTP port.
    let page = raw_exchange(proxy.addr, "GET", b"GET http://geist.proxy/ HTTP/1.1\r\nHost: geist.proxy\r\n\r\n").await;
    assert_eq!(page.status, 200, "{}", page.head);
    assert_eq!(page.header("content-type").as_deref(), Some("text/html; charset=utf-8"));
    let html = String::from_utf8(page.body).unwrap();
    assert_eq!(html, caserve::page(ca, Some(proxy.addr)));
    // The same page as `ca serve` gives, and it says which proxy answered.
    let alone = caserve::page(ca, None);
    assert!(html.contains("Certificate Trust Settings") && alone.contains("Certificate Trust Settings"));
    assert!(html.contains(&proxy.addr.port().to_string()), "{html}");
    for route in caserve::ROUTES {
        assert!(route == "/" || (html.contains(&format!("href=\"{route}\"")) && alone.contains(&format!("href=\"{route}\""))), "{route}");
    }

    // The files, by the name in any spelling and with the port said.
    let pem = raw_exchange(proxy.addr, "GET", b"GET http://GEIST.Proxy:80/geist-ca.pem HTTP/1.1\r\nHost: geist.proxy\r\n\r\n").await;
    assert_eq!((pem.status, pem.body.as_slice()), (200, ca.cert_pem().as_bytes()), "{}", pem.head);
    let profile = raw_exchange(proxy.addr, "GET", b"GET http://geist.proxy/geist-ca.mobileconfig HTTP/1.1\r\nHost: geist.proxy\r\n\r\n").await;
    assert_eq!((profile.status, profile.body), (200, caserve::mobileconfig(ca)));
    let missing = raw_exchange(proxy.addr, "GET", b"GET http://geist.proxy/nothing HTTP/1.1\r\nHost: geist.proxy\r\n\r\n").await;
    assert_eq!(missing.status, 404, "{}", missing.head);

    // Inside a tunnel to port 80 (what SOCKS, or a CONNECT, to the name gives): a path.
    let mut tunnel = tokio::io::BufReader::new(connect_through(proxy.addr, "geist.proxy:80").await);
    tunnel.write_all(b"GET /geist-ca.cer HTTP/1.1\r\nHost: geist.proxy\r\n\r\n").await.unwrap();
    let cer = tokio::time::timeout(std::time::Duration::from_secs(20), read_response(&mut tunnel, "GET")).await.expect("no answer in the tunnel").unwrap();
    assert_eq!(cer.status, 200, "{}", cer.head);
    assert!(cer.body.starts_with(&[0x30, 0x82]), "not DER");

    // Recorded like any other exchange, and marked as the proxy's own answer. Nothing was
    // sent anywhere: the name does not exist, and there is no error on record.
    let entries = proxy.entries(5).await;
    let exchanges: Vec<_> = entries.iter().filter(|e| e.kind == "http").collect();
    assert_eq!(exchanges.len(), 5, "{entries:#?}");
    for (entry, status) in exchanges.iter().zip([200, 200, 200, 404, 200]) {
        // The host as the client wrote it.
        assert!(entry.json["host"].as_str().unwrap().eq_ignore_ascii_case("geist.proxy"), "{}", entry.line);
        assert_eq!(entry.json["status"], status, "{}", entry.line);
        assert!(entry.json.get("err").is_none() && entry.json.get("incomplete").is_none(), "{}", entry.line);
        let raw = proxy.reader().raw(entry.seq).unwrap();
        assert!(raw.notes.iter().any(|note| note.contains("answered by the proxy")), "{:?}", raw.notes);
        assert_eq!(raw.outcome, "complete");
        assert!(raw.remote_addr.is_none(), "{:?}", raw.remote_addr);
    }
    let first = proxy.reader().raw(exchanges[0].seq).unwrap();
    assert_eq!(first.res_bytes, html.len() as u64);
    assert_eq!(std::fs::read(proxy.reader().response_body_path(first.seq)).unwrap(), html.as_bytes());

}

/// Over SOCKS5 the name and port 80 are all the proxy is told: it answers that itself too,
/// and with a focus list that names other hosts only.
#[tokio::test(flavor = "multi_thread")]
async fn the_magic_host_is_answered_over_socks_and_whatever_the_focus() {
    let proxy = start_proxy(|cfg| {
        cfg.socks = Some("127.0.0.1:0".parse().unwrap());
        cfg.focus = vec!["only.this.test".to_string()];
    })
    .await;
    let mut tcp = TcpStream::connect(proxy.running().socks_addr().unwrap()).await.unwrap();
    let mut hello = vec![5, 1, 0, 5, 1, 0, 3, caserve::MAGIC_HOST.len() as u8];
    hello.extend_from_slice(caserve::MAGIC_HOST.as_bytes());
    hello.extend_from_slice(&80u16.to_be_bytes());
    tcp.write_all(&hello).await.unwrap();
    let mut reply = [0u8; 12];
    tokio::time::timeout(std::time::Duration::from_secs(10), tcp.read_exact(&mut reply)).await.expect("no SOCKS reply").unwrap();
    assert_eq!(reply, [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut tcp = tokio::io::BufReader::new(tcp);
    tcp.write_all(b"GET /geist-ca.pem HTTP/1.1\r\nHost: geist.proxy\r\n\r\n").await.unwrap();
    let pem = tokio::time::timeout(std::time::Duration::from_secs(20), read_response(&mut tcp, "GET")).await.expect("no answer over SOCKS").unwrap();
    assert_eq!((pem.status, pem.body.as_slice()), (200, proxy.running().ca().cert_pem().as_bytes()), "{}", pem.head);
    let entries = proxy.entries(1).await;
    assert_eq!((entries[0].kind.as_str(), &entries[0].json["status"]), ("http", &serde_json::json!(200)), "{}", entries[0].line);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_loopback_address_needs_the_explicit_flag() {
    let (_tmp, ca) = new_ca();
    // Nothing is bound: the address is refused as it stands.
    for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        let error = caserve::serve(addr.parse().unwrap(), ca.clone()).await.err().unwrap_or_else(|| panic!("{addr} was served without the flag"));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
        assert!(error.to_string().contains("--lan"), "{error}");
    }
    // What is said when it is opened on purpose: what others get, and what they do not.
    let warning = caserve::network_warning("0.0.0.0:8890".parse().unwrap());
    assert!(warning.contains("0.0.0.0:8890") && warning.contains("certificate") && warning.contains("private key"), "{warning}");
    // This machine alone needs neither.
    let server = caserve::serve("127.0.0.1:0".parse().unwrap(), ca.clone()).await.unwrap();
    server.stop().await;
    let v6 = caserve::serve("[::1]:0".parse().unwrap(), ca).await;
    if let Ok(server) = v6 {
        server.stop().await;
    }
}
