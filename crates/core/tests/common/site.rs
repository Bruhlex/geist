//! The recording site: a local TLS server that keeps the ClientHello of every connection
//! that brought a request and, on HTTP/2, what the client said in SETTINGS, WINDOW_UPDATE,
//! PRIORITY and its first HEADERS — and what the tests that judge an upstream identity at
//! the site need around it. (Moved here unchanged from `tests/mirror.rs`, for `replay.rs`.)
//! A test file takes it in with `#[path = "common/site.rs"] mod site;` beside `mod common;`.
#![allow(dead_code)]

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use geist_fingerprint::{ClientHello, H2Priority, Hello, is_grease};
use geist_core::upstream::Identity;

use crate::common::*;

/// What an HTTP/2 client told the site before and with its first request.
#[derive(Debug, Clone, Default)]
pub struct SiteH2 {
    pub settings: Vec<(u16, u32)>,
    pub window_update: Option<u32>,
    pub priorities: Vec<(u32, bool, u32, u16)>,
    pub headers_priority: Option<(bool, u32, u16)>,
    pub pseudo: Vec<String>,
    pub first_stream: u32,
}

impl SiteH2 {
    pub fn akamai(&self) -> String {
        let priorities: Vec<H2Priority> =
            self.priorities.iter().map(|&(stream, exclusive, depends_on, weight)| H2Priority { stream, exclusive, depends_on, weight }).collect();
        let pseudo: Vec<&str> = self.pseudo.iter().map(String::as_str).collect();
        geist_fingerprint::akamai(&self.settings, self.window_update, &priorities, &pseudo)
    }
}

/// One connection that brought a request, as the site saw it.
#[derive(Debug, Clone)]
pub struct Visit {
    pub hello: ClientHello,
    pub h2: Option<SiteH2>,
    /// The first request's head, on HTTP/1.
    pub head: Option<String>,
}

/// Keeps what is read through it, until told to stop.
pub struct Tap {
    pub io: TcpStream,
    pub read: Arc<Mutex<Option<Vec<u8>>>>,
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

pub struct Site {
    pub port: u16,
    pub root_pem: String,
    pub visits: Arc<Mutex<Vec<Visit>>>,
    /// Every request head that arrived, on whatever connection.
    pub requests: Arc<std::sync::atomic::AtomicUsize>,
    /// How many connections are open: accepted, and not yet ended by either side.
    pub open: Arc<std::sync::atomic::AtomicUsize>,
}

impl Site {
    /// By name: a client then sends `server_name`, as it would to a real site.
    pub fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    pub fn visits(&self) -> Vec<Visit> {
        self.visits.lock().unwrap().clone()
    }

    pub fn requests(&self) -> usize {
        self.requests.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Waits until no connection to the site is open any more.
    pub async fn all_closed(&self) {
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
pub fn hpack_int(src: &[u8], n: u8) -> Option<(usize, usize)> {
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
pub fn pseudo_order(block: &[u8]) -> Vec<String> {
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

pub fn priority(src: &[u8]) -> (bool, u32, u16) {
    let word = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
    (word & 0x8000_0000 != 0, word & 0x7fff_ffff, src[4] as u16 + 1)
}

pub async fn frame<IO: AsyncWrite + Unpin>(io: &mut IO, kind: u8, flags: u8, stream: u32, payload: &[u8]) -> std::io::Result<()> {
    let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    out.extend([kind, flags]);
    out.extend(stream.to_be_bytes());
    out.extend(payload);
    io.write_all(&out).await?;
    io.flush().await
}

pub type Counter = std::sync::atomic::AtomicUsize;

pub async fn serve_h2<IO: AsyncRead + AsyncWrite + Unpin>(mut io: IO, hello: ClientHello, visits: &Mutex<Vec<Visit>>, requests: &Counter) -> std::io::Result<()> {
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

pub async fn serve_h1<IO: AsyncRead + AsyncWrite + Unpin>(mut io: IO, hello: ClientHello, visits: &Mutex<Vec<Visit>>, requests: &Counter) -> std::io::Result<()> {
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
pub fn site(alpn: &[&str]) -> Site {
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

pub fn profile(name: &str) -> wreq_util::Profile {
    wreq_util::Profile::VARIANTS.iter().copied().find(|p| serde_json::to_value(p).unwrap() == name).unwrap_or_else(|| panic!("no profile {name}"))
}

/// A `wreq` client that is the browser `name` to whoever looks, pointed at the proxy.
pub fn browser(proxy: &TestProxy, name: &str) -> wreq::ClientBuilder {
    browser_via(proxy.addr, proxy, name)
}

/// [`browser`], pointed at `via` instead of at the proxy itself.
pub fn browser_via(via: std::net::SocketAddr, proxy: &TestProxy, name: &str) -> wreq::ClientBuilder {
    let store = wreq::tls::trust::CertStore::builder().add_stack_pem_certs(proxy.ca_pem().as_bytes()).build().unwrap();
    wreq::Client::builder()
        .emulation(wreq_util::Emulation::builder().profile(profile(name)).build())
        .proxy(wreq::Proxy::all(format!("http://{via}")).unwrap())
        .tls_cert_store(store)
        .timeout(Duration::from_secs(20))
}

pub async fn proxy_for(site: &Site, identity: Identity) -> TestProxy {
    let roots = site.root_pem.clone();
    start_proxy(move |cfg| {
        cfg.upstream.extra_roots_pem = Some(roots);
        cfg.upstream.identity = identity;
    })
    .await
}

/// The record of connection `id`, once `ready` holds for it.
pub async fn conn_record(proxy: &TestProxy, id: u64, ready: impl Fn(&Value) -> bool) -> Value {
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
pub fn recorded_hello(record: &Value) -> ClientHello {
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
pub fn shape(hello: &ClientHello) -> Vec<String> {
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
pub fn assert_same_client(record: &Value, visit: &Visit) {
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
