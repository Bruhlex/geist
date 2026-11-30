//! The upstream identity, judged where it counts: at the site. A local TLS server keeps the
//! ClientHello of every connection that brought a request and, on HTTP/2, what the client
//! said in SETTINGS, WINDOW_UPDATE, PRIORITY and its first HEADERS. Whatever the proxy
//! claims about an exchange (`mirrored`, `nearest:…`, `profile:…`, `plain`) is compared
//! with what that server saw.

mod common;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::*;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use geist_fingerprint::{ClientHello, H2Priority, Hello, is_grease};
use geist_core::upstream::Identity;

/// What an HTTP/2 client told the site before and with its first request.
#[derive(Debug, Clone, Default)]
struct SiteH2 {
    settings: Vec<(u16, u32)>,
    window_update: Option<u32>,
    priorities: Vec<(u32, bool, u32, u16)>,
    headers_priority: Option<(bool, u32, u16)>,
    pseudo: Vec<String>,
    first_stream: u32,
}

impl SiteH2 {
    fn akamai(&self) -> String {
        let priorities: Vec<H2Priority> =
            self.priorities.iter().map(|&(stream, exclusive, depends_on, weight)| H2Priority { stream, exclusive, depends_on, weight }).collect();
        let pseudo: Vec<&str> = self.pseudo.iter().map(String::as_str).collect();
        geist_fingerprint::akamai(&self.settings, self.window_update, &priorities, &pseudo)
    }
}

/// One connection that brought a request, as the site saw it.
#[derive(Debug, Clone)]
struct Visit {
    hello: ClientHello,
    h2: Option<SiteH2>,
    /// The first request's head, on HTTP/1.
    head: Option<String>,
}

/// Keeps what is read through it, until told to stop.
struct Tap {
    io: TcpStream,
    read: Arc<Mutex<Option<Vec<u8>>>>,
}

impl AsyncRead for Tap {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let done = Pin::new(&mut self.io).poll_read(cx, buf);
        if let Some(kept) = self.read.lock().unwrap().as_mut() {
            kept.extend_from_slice(&buf.filled()[before..]);
        }
        done
    }
}

impl AsyncWrite for Tap {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct Site {
    port: u16,
    root_pem: String,
    visits: Arc<Mutex<Vec<Visit>>>,
    /// Every request head that arrived, on whatever connection.
    requests: Arc<std::sync::atomic::AtomicUsize>,
    /// How many connections are open: accepted, and not yet ended by either side.
    open: Arc<std::sync::atomic::AtomicUsize>,
}

impl Site {
    /// By name: a client then sends `server_name`, as it would to a real site.
    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    fn visits(&self) -> Vec<Visit> {
        self.visits.lock().unwrap().clone()
    }

    fn requests(&self) -> usize {
        self.requests.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Waits until no connection to the site is open any more.
    async fn all_closed(&self) {
        for _ in 0..200 {
            if self.open.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{} connections to the site are still open", self.open.load(std::sync::atomic::Ordering::SeqCst));
    }
}

/// An HPACK integer with an `n`-bit prefix: its value and how many bytes it took.
fn hpack_int(src: &[u8], n: u8) -> Option<(usize, usize)> {
    let mask = (1usize << n) - 1;
    let mut value = *src.first()? as usize & mask;
    if value < mask {
        return Some((value, 1));
    }
    let mut shift = 0;
    for (i, b) in src[1..].iter().enumerate() {
        value += (*b as usize & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Some((value, i + 2));
        }
    }
    None
}

/// The pseudo-header names a header block begins with, in order. They are all in the
/// static table, as fields or as names, so nothing has to be decoded: values are skipped.
fn pseudo_order(block: &[u8]) -> Vec<String> {
    let name = |index: usize| match index {
        1 => Some(":authority"),
        2 | 3 => Some(":method"),
        4 | 5 => Some(":path"),
        6 | 7 => Some(":scheme"),
        _ => None,
    };
    let mut order = Vec::new();
    let mut at = 0;
    while at < block.len() {
        let b = block[at];
        let index = if b & 0x80 != 0 {
            let Some((index, used)) = hpack_int(&block[at..], 7) else { break };
            at += used;
            index
        } else if b & 0xe0 == 0x20 {
            // A change of the table's size.
            let Some((_, used)) = hpack_int(&block[at..], 5) else { break };
            at += used;
            continue;
        } else {
            let Some((index, used)) = hpack_int(&block[at..], if b & 0x40 != 0 { 6 } else { 4 }) else { break };
            at += used;
            if index == 0 {
                break;
            }
            let Some((len, used)) = hpack_int(&block[at..], 7) else { break };
            at += used + len;
            index
        };
        match name(index) {
            Some(name) => order.push(name.to_string()),
            None => break,
        }
    }
    order
}

fn priority(src: &[u8]) -> (bool, u32, u16) {
    let word = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
    (word & 0x8000_0000 != 0, word & 0x7fff_ffff, src[4] as u16 + 1)
}

async fn frame<IO: AsyncWrite + Unpin>(io: &mut IO, kind: u8, flags: u8, stream: u32, payload: &[u8]) -> std::io::Result<()> {
    let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    out.extend([kind, flags]);
    out.extend(stream.to_be_bytes());
    out.extend(payload);
    io.write_all(&out).await?;
    io.flush().await
}

type Counter = std::sync::atomic::AtomicUsize;

async fn serve_h2<IO: AsyncRead + AsyncWrite + Unpin>(mut io: IO, hello: ClientHello, visits: &Mutex<Vec<Visit>>, requests: &Counter) -> std::io::Result<()> {
    let mut preface = [0u8; 24];
    io.read_exact(&mut preface).await?;
    frame(&mut io, 4, 0, 0, &[]).await?;
    let mut seen = SiteH2::default();
    let mut visited = false;
    loop {
        let mut head = [0u8; 9];
        io.read_exact(&mut head).await?;
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut payload = vec![0u8; len];
        io.read_exact(&mut payload).await?;
        match kind {
            4 if flags & 1 == 0 => {
                if seen.settings.is_empty() && !visited {
                    seen.settings = payload.chunks_exact(6).map(|s| (u16::from_be_bytes([s[0], s[1]]), u32::from_be_bytes([s[2], s[3], s[4], s[5]]))).collect();
                }
                frame(&mut io, 4, 1, 0, &[]).await?;
            }
            8 if stream == 0 && seen.window_update.is_none() && !visited => {
                seen.window_update = Some(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff);
            }
            2 if !visited => {
                let (exclusive, depends_on, weight) = priority(&payload);
                seen.priorities.push((stream, exclusive, depends_on, weight));
            }
            1 => {
                assert!(flags & 0x4 != 0, "the test site reads no CONTINUATION");
                requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if !visited {
                    let mut block = &payload[..];
                    if flags & 0x8 != 0 {
                        let pad = block[0] as usize;
                        block = &block[1..block.len() - pad];
                    }
                    if flags & 0x20 != 0 {
                        seen.headers_priority = Some(priority(block));
                        block = &block[5..];
                    }
                    seen.pseudo = pseudo_order(block);
                    seen.first_stream = stream;
                    visits.lock().unwrap().push(Visit { hello: hello.clone(), h2: Some(seen.clone()), head: None });
                    visited = true;
                }
                // `:status 200`, and that is all.
                frame(&mut io, 1, 0x4 | 0x1, stream, &[0x88]).await?;
            }
            6 if flags & 1 == 0 => frame(&mut io, 6, 1, 0, &payload).await?,
            _ => {}
        }
    }
}

async fn serve_h1<IO: AsyncRead + AsyncWrite + Unpin>(mut io: IO, hello: ClientHello, visits: &Mutex<Vec<Visit>>, requests: &Counter) -> std::io::Result<()> {
    let mut visited = false;
    loop {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(io.read_u8().await?);
        }
        requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if !visited {
            visits.lock().unwrap().push(Visit { hello: hello.clone(), h2: None, head: Some(String::from_utf8_lossy(&head).into_owned()) });
            visited = true;
        }
        io.write_all(OK_RESPONSE).await?;
        io.flush().await?;
    }
}

/// The recording site. It speaks what `alpn` lists, and answers every request with 200.
fn site(alpn: &[&str]) -> Site {
    let (config, root_pem) = test_server_config(alpn);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = TcpListener::from_std(listener).unwrap();
    let visits = Arc::new(Mutex::new(Vec::new()));
    let all = visits.clone();
    let requests = Arc::new(Counter::new(0));
    let counted = requests.clone();
    let open = Arc::new(Counter::new(0));
    let opened = open.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let (acceptor, visits, requests, open) = (acceptor.clone(), all.clone(), counted.clone(), opened.clone());
            open.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let read = Arc::new(Mutex::new(Some(Vec::new())));
                if let Ok(tls) = acceptor.accept(Tap { io: tcp, read: read.clone() }).await {
                    let first = read.lock().unwrap().take().unwrap_or_default();
                    let Hello::Complete(hello) = geist_fingerprint::client_hello(&first) else { panic!("the site could not read the ClientHello it accepted") };
                    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                    // Until the other side ends the connection.
                    let _ = if h2 { serve_h2(tls, hello, &visits, &requests).await } else { serve_h1(tls, hello, &visits, &requests).await };
                }
                open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            });
        }
    });
    Site { port, root_pem, visits, requests, open }
}

fn profile(name: &str) -> wreq_util::Profile {
    wreq_util::Profile::VARIANTS.iter().copied().find(|p| serde_json::to_value(p).unwrap() == name).unwrap_or_else(|| panic!("no profile {name}"))
}

/// A `wreq` client that is the browser `name` to whoever looks, pointed at the proxy.
fn browser(proxy: &TestProxy, name: &str) -> wreq::ClientBuilder {
    browser_via(proxy.addr, proxy, name)
}

/// [`browser`], pointed at `via` instead of at the proxy itself.
fn browser_via(via: std::net::SocketAddr, proxy: &TestProxy, name: &str) -> wreq::ClientBuilder {
    let store = wreq::tls::trust::CertStore::builder().add_stack_pem_certs(proxy.ca_pem().as_bytes()).build().unwrap();
    wreq::Client::builder()
        .emulation(wreq_util::Emulation::builder().profile(profile(name)).build())
        .proxy(wreq::Proxy::all(format!("http://{via}")).unwrap())
        .tls_cert_store(store)
        .timeout(Duration::from_secs(20))
}

async fn proxy_for(site: &Site, identity: Identity) -> TestProxy {
    let roots = site.root_pem.clone();
    start_proxy(move |cfg| {
        cfg.upstream.extra_roots_pem = Some(roots);
        cfg.upstream.identity = identity;
    })
    .await
}

/// The record of connection `id`, once `ready` holds for it.
async fn conn_record(proxy: &TestProxy, id: u64, ready: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..200 {
        if let Ok(text) = proxy.reader().connection_json(id) {
            if let Ok(record) = serde_json::from_str::<Value>(&text) {
                if ready(&record) {
                    return record;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("connection {id} never got there: {:?}", proxy.reader().connection_json(id));
}

/// The hello a connection's record holds, parsed anew from its bytes.
fn recorded_hello(record: &Value) -> ClientHello {
    let message = BASE64.decode(record["client_hello"]["raw"].as_str().expect("no hello on record")).unwrap();
    let mut stream = Vec::new();
    for piece in message.chunks(16384) {
        stream.extend([0x16, 3, 1]);
        stream.extend((piece.len() as u16).to_be_bytes());
        stream.extend(piece);
    }
    match geist_fingerprint::client_hello(&stream) {
        Hello::Complete(hello) => hello,
        _ => panic!("the recorded hello does not parse"),
    }
}

/// Everything of a hello that tells one client from another, GREASE values made one value
/// and what is random by nature (keys, the padding's and the ECH placeholder's bytes) left
/// out. Written here, apart from the proxy's own comparison, on purpose.
fn shape(hello: &ClientHello) -> Vec<String> {
    let g = |v: u16| if is_grease(v) { "GREASE".to_string() } else { v.to_string() };
    let list = |values: &[u16]| values.iter().map(|v| g(*v)).collect::<Vec<_>>().join("-");
    let mut out = vec![
        format!("version {}", hello.legacy_version),
        format!("session id {} bytes", hello.session_id.len()),
        format!("compression {:?}", hello.compression_methods),
        format!("ciphers {}", list(&hello.cipher_suites)),
        format!("extensions {}", list(&hello.extensions.iter().map(|e| e.id).collect::<Vec<_>>())),
        format!("sni {:?}", hello.sni()),
        format!("alpn {:?}", hello.alpn()),
        format!("versions {}", list(&hello.supported_versions())),
        format!("groups {}", list(&hello.groups())),
        format!("key shares {}", list(&hello.key_share_groups())),
        format!("sigalgs {}", list(&hello.signature_algorithms())),
        format!("point formats {:?}", hello.ec_point_formats()),
        format!("cert compression {:?}", hello.cert_compression()),
        format!("alps {:?}", hello.alps()),
        format!("psk modes {:?}", hello.psk_modes()),
        format!("record size limit {:?}", hello.record_size_limit()),
        format!("delegated credentials {:?}", hello.delegated_credentials()),
    ];
    for e in &hello.extensions {
        // The rest byte for byte: status_request, extended_master_secret, renegotiation_info,
        // signed_certificate_timestamp, session_ticket (empty without a session).
        if matches!(e.id, 5 | 23 | 65281 | 18 | 35) {
            out.push(format!("ext {} = {:02x?}", e.id, e.data));
        }
        if e.id == 51 {
            // Each share's length, without its key.
            let mut lens = Vec::new();
            let mut rest = e.data.get(2..).unwrap_or_default();
            while rest.len() >= 4 {
                let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
                lens.push(len);
                rest = rest.get(4 + len..).unwrap_or_default();
            }
            out.push(format!("key share sizes {lens:?}"));
        }
    }
    out
}

/// Asserts that the site saw the client the proxy recorded: every fingerprint, and the
/// hello part by part.
fn assert_same_client(record: &Value, visit: &Visit) {
    let client = recorded_hello(record);
    assert_eq!(visit.hello.ja3().text, client.ja3().text, "JA3 (GREASE left out) differs at the site");
    assert_eq!(visit.hello.ja3().hash, record["client_hello"]["ja3_hash"].as_str().unwrap());
    assert_eq!(visit.hello.ja4().ja4, client.ja4().ja4, "JA4 differs at the site");
    assert_eq!(visit.hello.ja4().ja4_r, client.ja4().ja4_r, "JA4_r differs at the site");
    assert_eq!(shape(&visit.hello), shape(&client), "the hello differs at the site");
    match (&visit.h2, record["h2"]["fingerprint"].as_str()) {
        (Some(site), Some(client)) => {
            assert_eq!(site.akamai(), client, "the Akamai HTTP/2 fingerprint differs at the site");
            let headers_priority = site.headers_priority.map(|(exclusive, depends_on, weight)| serde_json::json!({"exclusive": exclusive, "depends_on": depends_on, "weight": weight}));
            assert_eq!(headers_priority.unwrap_or(Value::Null), record["h2"]["headers_priority"], "the HEADERS priority differs at the site");
        }
        (None, None) => {}
        (site, client) => panic!("HTTP/2 on one side only: site {site:?}, client {client:?}"),
    }
}

fn conn_lines(proxy: &TestProxy) -> Vec<Value> {
    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    index.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|l| l["kind"] == "conn").collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn chrome_is_mirrored_and_the_site_sees_the_same_client() {
    let site = site(&["h2", "http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    assert_eq!(proxy.running().upstream_label(), "mirror");
    let chrome = browser(&proxy, "chrome_149").build().unwrap();
    let res = chrome.get(site.url("/")).header("x-test", "1").send().await.unwrap();
    assert_eq!((res.status(), res.version()), (wreq::StatusCode::OK, wreq::Version::HTTP_2));

    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["upstream"], "mirror");
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.identity.as_deref(), Some("mirrored"), "{:?}", conn_record(&proxy, 1, |_| true).await["identity"]);
    let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
    assert_eq!(record["identity"]["kind"], "mirrored", "{}", record["identity"]);
    // The line of the index was written with the identity already known.
    let lines = conn_lines(&proxy);
    assert_eq!((lines.len(), lines[0]["identity"].as_str()), (1, Some("mirrored")), "{lines:?}");
    assert!(proxy.reader().connection_text(1).unwrap().contains("mirrored"));

    let visits = site.visits();
    assert_eq!(visits.len(), 1, "{visits:#?}");
    assert_same_client(&record, &visits[0]);
    // What Chrome's hello is known by is all there, at the site too: GREASE, ALPS for h2
    // under its newer number, brotli for certificates, a post-quantum key share.
    let seen = &visits[0].hello;
    assert!(is_grease(seen.cipher_suites[0]) && is_grease(seen.extensions[0].id));
    assert_eq!(seen.alps(), Some((17613, vec!["h2".to_string()])));
    assert_eq!(seen.cert_compression(), [2]);
    assert_eq!(seen.alpn(), ["h2", "http/1.1"]);
    assert!(seen.key_share_groups().contains(&4588));
    assert_eq!(visits[0].h2.as_ref().unwrap().akamai(), "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p");
}

/// One connection through the proxy as the browser `name`; what the proxy claimed and
/// whether the site agrees. Returns the claim.
async fn claim_of(name: &str, family: &str) -> String {
    let site = site(&["h2", "http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    let client = browser(&proxy, name).build().unwrap();
    let res = client.get(site.url("/")).send().await.unwrap();
    assert_eq!(res.status(), 200);
    proxy.entries(1).await;
    let claim = proxy.reader().raw(1).unwrap().identity.expect("no identity on the exchange");
    let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
    let visits = site.visits();
    assert_eq!(visits.len(), 1);
    if claim == "mirrored" {
        assert_eq!(record["identity"]["kind"], "mirrored");
        assert_same_client(&record, &visits[0]);
    } else {
        // Not the client: then a profile of its family, and the record says what stood in the way.
        assert!(claim.starts_with(&format!("nearest:{family}_")), "{name} got {claim}");
        assert_eq!(record["identity"]["kind"], "nearest");
        assert_eq!(Some(claim.as_str()), record["identity"]["profile"].as_str().map(|p| format!("nearest:{p}")).as_deref());
        assert!(!record["identity"]["why"].as_str().unwrap_or_default().is_empty(), "{record}");
    }
    eprintln!("{name}: {claim} ({})", record["identity"]["why"]);
    claim
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_claimed_for_firefox_is_true_at_the_site() {
    claim_of("firefox_151", "firefox").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_claimed_for_safari_is_true_at_the_site() {
    claim_of("safari_26.4", "safari").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_claimed_for_older_browsers_is_true_at_the_site() {
    for (name, family) in [("chrome_120", "chrome"), ("firefox_128", "firefox"), ("safari_17.5", "safari"), ("edge_148", "edge")] {
        claim_of(name, family).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http1_client_is_mirrored_in_its_tls_and_its_line_says_so_from_the_start() {
    let site = site(&["http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    let chrome = browser(&proxy, "chrome_149").http1_only().build().unwrap();
    let res = chrome.get(site.url("/")).header("X-Test", "1").send().await.unwrap();
    assert_eq!((res.status(), res.version()), (wreq::StatusCode::OK, wreq::Version::HTTP_11));
    proxy.entries(1).await;
    assert_eq!(proxy.reader().raw(1).unwrap().identity.as_deref(), Some("mirrored"));
    let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
    let lines = conn_lines(&proxy);
    assert_eq!((lines.len(), lines[0]["identity"].as_str(), lines[0]["h2"].is_null()), (1, Some("mirrored"), true), "{lines:?}");
    let visits = site.visits();
    assert_same_client(&record, &visits[0]);
    assert_eq!(visits[0].hello.alpn(), ["http/1.1"]);
    // And the head is the client's, line for line: order and casing.
    let sent: Vec<String> = proxy.reader().raw(1).unwrap().req_headers.iter().map(|h| format!("{}: {}", h.name, String::from_utf8_lossy(&h.value))).collect();
    let head = visits[0].head.clone().unwrap();
    let arrived: Vec<&str> = head.trim_end().split("\r\n").skip(1).collect();
    // (The test's client spells its headers in lower case; the proxy passes on what came.)
    assert!(sent.len() > 5 && sent.iter().any(|line| line == "x-test: 1"), "{sent:?}");
    assert_eq!(arrived, sent);
}

/// Safari's hello is the same on every connection (Chrome shuffles its extensions, so no
/// two of its connections look alike anyway): were upstream connections told apart by the
/// hello alone, the three client connections here would be one connection at the site.
#[tokio::test(flavor = "multi_thread")]
async fn every_connection_of_a_mirrored_client_is_a_connection_of_its_own_at_the_site() {
    let site = site(&["h2", "http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    // One browser, two connections one after the other: its session cache is its own.
    let safari = browser(&proxy, "safari_26.4").pool_max_idle_per_host(0).build().unwrap();
    for task in ["a", "b"] {
        assert_eq!(safari.get(site.url("/")).header("cookie", format!("task={task}")).send().await.unwrap().status(), 200);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // And another instance of the same browser: another task, another account.
    let other = browser(&proxy, "safari_26.4").build().unwrap();
    assert_eq!(other.get(site.url("/")).header("cookie", "task=c").send().await.unwrap().status(), 200);
    proxy.entries(3).await;
    assert_eq!(proxy.reader().connections().unwrap().len(), 3, "the test's clients did not make three connections");
    let visits = site.visits();
    assert_eq!((visits.len(), site.requests()), (3, 3), "three client connections are three connections to the site, each with its one request");
    for (i, visit) in visits.iter().enumerate() {
        let record = conn_record(&proxy, i as u64 + 1, |r| !r["identity"].is_null()).await;
        // The proxy hands out no tickets, so the client's later hellos offer none; and
        // the proxy's own later hellos to the site offer none either.
        assert!(!recorded_hello(&record).extensions.iter().any(|e| e.id == 41), "the client offered a session to the proxy");
        assert!(!visit.hello.extensions.iter().any(|e| e.id == 41), "the proxy offered the site a session");
        assert_eq!(record["identity"]["kind"], "mirrored", "{}", record["identity"]);
        assert_same_client(&record, visit);
    }
    // A connection to the site lasts as long as the client's connection it belongs to, and
    // no longer: when the clients are gone, nothing of theirs is kept open (or kept at all).
    drop((safari, other));
    site.all_closed().await;
}

/// The same for Chrome, whose connections differ: two of one browser are two at the site.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_connection_of_a_mirrored_client_resumes_nothing() {
    let site = site(&["h2", "http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    let chrome = browser(&proxy, "chrome_149").pool_max_idle_per_host(0).build().unwrap();
    for _ in 0..2 {
        assert_eq!(chrome.get(site.url("/")).send().await.unwrap().status(), 200);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    proxy.entries(2).await;
    let visits = site.visits();
    assert_eq!(visits.len(), 2, "two client connections are two connections to the site");
    for (i, visit) in visits.iter().enumerate() {
        let record = conn_record(&proxy, i as u64 + 1, |r| !r["identity"].is_null()).await;
        assert!(!recorded_hello(&record).extensions.iter().any(|e| e.id == 41), "the client offered a session to the proxy");
        assert!(!visit.hello.extensions.iter().any(|e| e.id == 41), "the proxy offered the site a session");
        assert_eq!(record["identity"]["kind"], "mirrored", "{}", record["identity"]);
        assert_same_client(&record, visit);
    }
}

/// A proxy in front of the proxy that asks it for `target`, whatever its own client asked
/// for: how a client comes to name one site in its tunnel and another in its hello.
fn relay(proxy: std::net::SocketAddr, target: String) -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else { return };
            let target = target.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = client.read_u8().await else { return };
                    head.push(byte);
                }
                let mut tunnel = connect_through(proxy, &target).await;
                if client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut tunnel).await;
                }
            });
        }
    });
    addr
}

/// A client that sends no server_name (it asked the proxy for the site by name, so the
/// proxy knows where to go): the site must see a hello without one too, or the exchange
/// must not be called `mirrored`.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_names_no_site_in_its_hello_is_mirrored_without_one() {
    let site = site(&["h2", "http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    for (i, name) in ["chrome_149", "safari_26.4", "firefox_151"].into_iter().enumerate() {
        let client = browser(&proxy, name).tls_sni(false).build().unwrap();
        assert_eq!(client.get(site.url("/")).send().await.unwrap().status(), 200, "{name}");
        proxy.entries(i + 1).await;
        let claim = proxy.reader().raw(i as u64 + 1).unwrap().identity.expect("no identity on the exchange");
        let record = conn_record(&proxy, i as u64 + 1, |r| !r["identity"].is_null()).await;
        assert_eq!(recorded_hello(&record).sni(), None, "the test's client did name the site");
        let visit = &site.visits()[i];
        if claim == "mirrored" {
            assert_eq!(record["identity"]["kind"], "mirrored");
            assert_eq!(visit.hello.sni(), None, "{name}: the site was named to the site, and the client had not named it");
            assert_same_client(&record, visit);
        } else {
            assert!(claim.starts_with("nearest:"), "{name} got {claim}");
            assert!(!record["identity"]["why"].as_str().unwrap_or_default().is_empty(), "{record}");
        }
        // Chrome with a name is mirrored (above); without one it is no harder.
        assert!(name != "chrome_149" || claim == "mirrored", "{name} got {claim}: {}", record["identity"]["why"]);
    }
}

/// A tunnel asked for by one name and a hello that names another: the requests inside go to
/// the tunnel's site, and the upstream library names that one to it. That is not the
/// client's hello, and is not called so.
#[tokio::test(flavor = "multi_thread")]
async fn a_hello_that_names_another_site_than_the_request_goes_to_is_not_called_mirrored() {
    let site = site(&["http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    let relay = relay(proxy.addr, format!("localhost:{}", site.port));
    let chrome = browser_via(relay, &proxy, "chrome_149").http1_only().build().unwrap();
    let res = chrome.get(format!("https://site-b.test:{}/", site.port)).send().await.unwrap();
    let entries = proxy.entries(1).await;
    assert_eq!(res.status(), 200, "{}", entries[0].json);
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!(raw.url, site.url("/"));
    let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
    assert_eq!(recorded_hello(&record).sni().as_deref(), Some("site-b.test"));
    let visit = &site.visits()[0];
    assert_eq!(visit.hello.sni().as_deref(), Some("localhost"));
    // What the site saw names another site than the client's hello did: whatever else is
    // alike, it is not that hello.
    let claim = raw.identity.expect("no identity on the exchange");
    assert!(claim.starts_with("nearest:chrome_"), "{claim}");
    assert_eq!(record["identity"]["kind"], "nearest", "{}", record["identity"]);
    let why = record["identity"]["why"].as_str().unwrap_or_default();
    assert!(why.contains("site-b.test") && why.contains("localhost"), "{why}");
    assert_eq!(conn_lines(&proxy)[0]["identity"].as_str(), Some(claim.as_str()));
}

/// A client that chose the address itself (the tunnel is asked for by address, the hello
/// names the site): mirrored, at that address, and on a connection of its own each time.
#[tokio::test(flavor = "multi_thread")]
async fn a_mirrored_client_that_chose_the_address_is_mirrored_there() {
    let site = site(&["h2", "http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    let relay = relay(proxy.addr, format!("127.0.0.1:{}", site.port));
    for i in 1..=2u64 {
        let safari = browser_via(relay, &proxy, "safari_26.4").build().unwrap();
        assert_eq!(safari.get(site.url("/")).send().await.unwrap().status(), 200);
        proxy.entries(i as usize).await;
        let record = conn_record(&proxy, i, |r| !r["identity"].is_null()).await;
        assert_eq!(record["target"], format!("127.0.0.1:{}", site.port));
        assert_eq!(proxy.reader().raw(i).unwrap().identity.as_deref(), Some("mirrored"), "{}", record["identity"]);
    }
    let visits = site.visits();
    assert_eq!((visits.len(), site.requests()), (2, 2), "{visits:#?}");
    for (i, visit) in visits.iter().enumerate() {
        assert_same_client(&conn_record(&proxy, i as u64 + 1, |r| !r["identity"].is_null()).await, visit);
    }
}

/// `curl` is no browser. The one macOS ships (on LibreSSL) offers cipher suites the upstream
/// library does not have: it is not mirrored, and its record says which. Another build of
/// it is held to the same as every client: whatever is claimed is true at the site.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_claimed_for_curl_is_true_and_the_one_on_libressl_is_not_mirrored() {
    let Ok(version) = std::process::Command::new("curl").arg("--version").output() else {
        eprintln!("curl is not installed: skipped");
        return;
    };
    let libressl = String::from_utf8_lossy(&version.stdout).contains("LibreSSL");
    let site = site(&["h2", "http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    let ca = proxy.tmp.path().join("ca").join("ca.pem");
    let (proxy_url, url) = (format!("http://{}", proxy.addr), site.url("/"));
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("curl")
            .args(["-sS", "--max-time", "20", "--noproxy", "", "--proxy", &proxy_url, "--cacert"])
            .arg(&ca)
            .args(["-o", "/dev/null", "-w", "%{http_code}", &url])
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("ALL_PROXY")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "200", "{}", String::from_utf8_lossy(&out.stderr));
    proxy.entries(1).await;
    let claim = proxy.reader().raw(1).unwrap().identity.expect("no identity on the exchange");
    let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
    let why = record["identity"]["why"].as_str().unwrap_or_default().to_string();
    eprintln!("curl: {claim} ({why}); its JA4 {}, at the site {}", record["client_hello"]["ja4"], site.visits()[0].hello.ja4().ja4);
    if libressl {
        assert_ne!(claim, "mirrored", "LibreSSL's hello cannot be sent by the upstream library");
        assert!(why.contains("cipher suite 0x"), "{why}");
    }
    if claim == "mirrored" {
        // Only if it is true.
        assert_same_client(&record, &site.visits()[0]);
    } else {
        assert!(claim == "plain" || claim.starts_with("nearest:"), "{claim}");
        assert!(!why.is_empty(), "{record}");
        assert_eq!(conn_lines(&proxy)[0]["identity"].as_str(), Some(claim.as_str()));
        // And what the site saw is then not curl's hello: the record does not pretend so.
        assert_ne!(site.visits()[0].hello.ja4().ja4, record["client_hello"]["ja4"].as_str().unwrap());
    }
}

/// A TLS client that is no browser (rustls), speaking HTTP/1 by hand through the proxy.
async fn by_hand(proxy: &TestProxy, site: &Site, request: &str) -> String {
    let tcp = connect_through(proxy.addr, &format!("localhost:{}", site.port)).await;
    let mut tls = tls_connect(tcp, &proxy.ca_pem(), "localhost", &["http/1.1"]).await.unwrap();
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut answer = vec![0u8; OK_RESPONSE.len()];
    tls.read_exact(&mut answer).await.unwrap();
    String::from_utf8_lossy(&answer).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_reach_the_site_in_the_clients_order_and_casing_in_every_mode() {
    for (identity, claim) in [
        (Identity::Mirror, None),
        (Identity::Profile("chrome_149".to_string()), Some("profile:chrome_149")),
        (Identity::Plain, Some("plain")),
    ] {
        let site = site(&["http/1.1"]);
        let proxy = proxy_for(&site, identity.clone()).await;
        let request = format!("GET /p HTTP/1.1\r\nX-First: 1\r\nHost: localhost:{}\r\naCCept: */*\r\nx-LAST: z\r\n\r\n", site.port);
        assert!(by_hand(&proxy, &site, &request).await.starts_with("HTTP/1.1 200"));
        proxy.entries(1).await;
        let visits = site.visits();
        assert_eq!(visits[0].head.as_deref(), Some(request.as_str()), "{identity:?}");
        let got = proxy.reader().raw(1).unwrap().identity.expect("no identity on the exchange");
        let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
        match claim {
            Some(claim) => assert_eq!(got, claim),
            // rustls is no browser and nothing the upstream library can be made to look
            // like: whatever is claimed, it is not `mirrored` unless the site agrees.
            None if got == "mirrored" => assert_same_client(&record, &visits[0]),
            None => {
                assert!(got == "plain" || got.starts_with("nearest:"), "{got}");
                assert!(!record["identity"]["why"].as_str().unwrap_or_default().is_empty(), "{record}");
            }
        }
        let seen = &visits[0].hello;
        match identity {
            // The fixed profile is what the site sees, whoever the client is.
            Identity::Profile(_) => assert!(seen.alps().is_some() && is_grease(seen.cipher_suites[0]), "{:?}", shape(seen)),
            // No emulation: nothing of a browser's.
            Identity::Plain => assert!(seen.alps().is_none() && !seen.cipher_suites.iter().any(|c| is_grease(*c)), "{:?}", shape(seen)),
            Identity::Mirror => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fixed_profile_is_named_and_is_what_the_site_sees() {
    let site = site(&["h2", "http/1.1"]);
    let proxy = proxy_for(&site, Identity::Profile("firefox_151".to_string())).await;
    assert_eq!(proxy.running().upstream_label(), "profile:firefox_151");
    let chrome = browser(&proxy, "chrome_149").build().unwrap();
    assert_eq!(chrome.get(site.url("/")).send().await.unwrap().status(), 200);
    proxy.entries(1).await;
    assert_eq!(proxy.reader().raw(1).unwrap().identity.as_deref(), Some("profile:firefox_151"));
    let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
    assert_eq!((record["identity"]["kind"].as_str(), record["identity"]["profile"].as_str()), (Some("profile"), Some("firefox_151")));
    // Firefox at the site, though Chrome asked: its pseudo-header order, no GREASE.
    let visit = &site.visits()[0];
    assert_eq!(visit.h2.as_ref().unwrap().pseudo, [":method", ":path", ":authority", ":scheme"]);
    assert!(!visit.hello.cipher_suites.iter().any(|c| is_grease(*c)));
    assert_ne!(visit.hello.ja4().ja4, record["client_hello"]["ja4"].as_str().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_http_request_gets_no_identity_claim() {
    let origin = origin_raw_h1();
    let proxy = start_proxy(|_| {}).await;
    let res = raw_exchange(proxy.addr, "GET", format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/"), origin.authority()).as_bytes()).await;
    assert_eq!(res.status, 200);
    let entries = proxy.entries(1).await;
    assert_eq!(entries[0].json["upstream"], "mirror");
    assert_eq!(proxy.reader().raw(1).unwrap().identity, None);
    let record = conn_record(&proxy, 1, |_| true).await;
    assert!(record["identity"].is_null(), "{record}");
    assert!(!proxy.reader().detail(1).unwrap().contains("identity"));
}

/// The mirror offers the site the client's ALPN list, so the site chooses the version. With
/// the probe off the proxy cannot know what it will choose before the first request: a site
/// that then answers in another version than the client speaks is a failed exchange, said
/// plainly. What the site chose is known from then on: nothing more is sent on connections
/// that speak the other version, and a client's next connection is answered in the site's.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_that_answers_a_mirrored_hello_in_another_version_is_a_failure_not_a_translation() {
    let site = site(&["http/1.1"]);
    let roots = site.root_pem.clone();
    let proxy = start_proxy(move |cfg| {
        cfg.upstream.extra_roots_pem = Some(roots);
        cfg.probe = geist_core::Probe::Off;
    })
    .await;
    // Offered h2 and http/1.1 without the site being asked, the client takes h2.
    let chrome = browser(&proxy, "chrome_149").build().unwrap();
    let first = chrome.get(site.url("/one")).send().await.unwrap();
    assert_eq!((first.status(), first.version()), (wreq::StatusCode::BAD_GATEWAY, wreq::Version::HTTP_2));
    let second = chrome.get(site.url("/two")).send().await.unwrap();
    assert_eq!((second.status(), second.version()), (wreq::StatusCode::BAD_GATEWAY, wreq::Version::HTTP_2));
    let entries = proxy.entries(2).await;
    let error = |i: usize| entries[i].json["err"].as_str().unwrap_or_default().to_string();
    assert!(error(0).contains("chose HTTP/1.1") && error(0).contains("translates nothing"), "{}", error(0));
    assert!(error(1).contains("not sent") && error(1).contains("chose HTTP/1.1"), "{}", error(1));
    // It went out once, and the record does not hide that; then never again on that connection.
    assert_eq!(site.requests(), 1);
    // The hello the site did see was the client's all the same.
    let record = conn_record(&proxy, 1, |r| !r["identity"].is_null()).await;
    assert_eq!(shape(&site.visits()[0].hello), shape(&recorded_hello(&record)));

    // A client that speaks HTTP/1.1 only agrees with this site and always did: it is served.
    let http1 = browser(&proxy, "chrome_149").http1_only().build().unwrap();
    let third = http1.get(site.url("/three")).send().await.unwrap();
    assert_eq!((third.status(), third.version()), (wreq::StatusCode::OK, wreq::Version::HTTP_11));
    // And the next connection of a client that offers both is answered in what the site
    // chose for such a client: it is served too, and the site sees its whole hello.
    let again = browser(&proxy, "chrome_149").build().unwrap();
    let fourth = again.get(site.url("/four")).send().await.unwrap();
    assert_eq!((fourth.status(), fourth.version()), (wreq::StatusCode::OK, wreq::Version::HTTP_11));
    let entries = proxy.entries(4).await;
    assert!(entries[2].json["err"].is_null() && entries[3].json["err"].is_null(), "{:?} / {:?}", entries[2].json, entries[3].json);
    assert_eq!(site.requests(), 3);
    let (record, visit) = (conn_record(&proxy, 3, |r| !r["identity"].is_null()).await, &site.visits()[2]);
    assert_eq!(proxy.reader().raw(4).unwrap().identity.as_deref(), Some("mirrored"));
    assert_eq!(visit.hello.alpn(), ["h2", "http/1.1"]);
    assert_same_client(&record, visit);
    // No handshake but the clients' own reached the site: three requests, three connections.
    assert_eq!(site.visits().len(), 3);
}

/// With the probe off and a site that speaks HTTP/2, nothing fails: a client that offers
/// both is answered h2 and the site picks h2; one that offers HTTP/1.1 only gets that.
#[tokio::test(flavor = "multi_thread")]
async fn without_the_probe_a_site_that_speaks_both_serves_every_client() {
    let site = site(&["h2", "http/1.1"]);
    let roots = site.root_pem.clone();
    let proxy = start_proxy(move |cfg| {
        cfg.upstream.extra_roots_pem = Some(roots);
        cfg.probe = geist_core::Probe::Off;
    })
    .await;
    let both = browser(&proxy, "chrome_149").build().unwrap();
    let first = both.get(site.url("/")).send().await.unwrap();
    assert_eq!((first.status(), first.version()), (wreq::StatusCode::OK, wreq::Version::HTTP_2));
    let http1 = browser(&proxy, "chrome_149").http1_only().build().unwrap();
    let second = http1.get(site.url("/")).send().await.unwrap();
    assert_eq!((second.status(), second.version()), (wreq::StatusCode::OK, wreq::Version::HTTP_11));
    let third = browser(&proxy, "chrome_149").build().unwrap().get(site.url("/")).send().await.unwrap();
    assert_eq!((third.status(), third.version()), (wreq::StatusCode::OK, wreq::Version::HTTP_2));
    proxy.entries(3).await;
    assert_eq!((site.requests(), site.visits().len()), (3, 3));
}

/// An upgrade (WebSocket) leaves through the proxy's own TLS client, not the mirror: the
/// connection's record must not go on saying `mirrored` for a request the site saw rustls for.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_whose_request_was_an_upgrade_is_not_recorded_as_mirrored() {
    let site = site(&["http/1.1"]);
    let proxy = proxy_for(&site, Identity::Mirror).await;
    let chrome = browser(&proxy, "chrome_149").http1_only().build().unwrap();
    // (The test site answers 200 to everything; the proxy's way out is the same.)
    let res = chrome.get(site.url("/socket")).header("connection", "Upgrade").header("upgrade", "websocket").send().await.unwrap();
    assert_eq!(res.status(), 200);
    // The exchange lasts as long as the connection it became.
    drop((res, chrome));
    proxy.entries(1).await;
    let raw = proxy.reader().raw(1).unwrap();
    assert_eq!((raw.upstream.as_str(), raw.identity.as_deref()), ("plain:rustls", None));
    let record = conn_record(&proxy, 1, |r| !r["end"].is_null()).await;
    // The site saw rustls: no GREASE, nothing of Chrome's.
    let visit = &site.visits()[0];
    assert!(!visit.hello.cipher_suites.iter().any(|c| is_grease(*c)));
    assert_ne!(visit.hello.ja4().ja4, record["client_hello"]["ja4"].as_str().unwrap());
    assert_eq!(record["identity"]["kind"], "plain", "{}", record["identity"]);
    assert!(record["identity"]["why"].as_str().unwrap_or_default().contains("rustls"), "{}", record["identity"]);
}

/// Where the line is below which the upstream library keeps a connection's WINDOW_UPDATE
/// to itself: `mirror::h2_options` turns down what is below it.
#[tokio::test(flavor = "multi_thread")]
async fn the_upstream_library_sends_no_window_update_below_half_the_first_window() {
    let site = site(&["h2"]);
    let store = wreq::tls::trust::CertStore::builder().add_stack_pem_certs(site.root_pem.as_bytes()).build().unwrap();
    for (increment, sent) in [(1000u32, None), (32766, None), (32767, Some(32767)), (40000, Some(40000))] {
        let options = wreq::http2::Http2Options::builder().initial_connection_window_size(65535 + increment).build();
        let client = wreq::Client::builder().http2_options(options).tls_cert_store(store.clone()).no_proxy().build().unwrap();
        assert_eq!(client.get(site.url("/")).send().await.unwrap().status(), 200);
        assert_eq!(site.visits().last().unwrap().h2.as_ref().unwrap().window_update, sent, "an increment of {increment}");
    }
}
