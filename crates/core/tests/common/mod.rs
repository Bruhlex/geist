//! Local stand-ins for the outside world: origin servers (plain HTTP/1 that keeps the bytes
//! it received, TLS with HTTP/1 and/or HTTP/2 under a test CA of its own) and an upstream
//! HTTP proxy. Everything binds 127.0.0.1 on a free port and must be started from inside a
//! tokio runtime.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use geist_core::http1::{self, BodyReader, HeadError, Header, ResponseHead};
use geist_core::session::{IndexEntry, Session, SessionReader};
use geist_core::upstream::UpstreamConfig;
use geist_core::{Config, Control, Probe, Proxy, RunningProxy};

pub const OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";

/// One request as an origin received it.
#[derive(Debug, Clone)]
pub struct Seen {
    /// `HTTP/1.1` or `HTTP/2.0`.
    pub version: String,
    pub method: String,
    /// The request target (HTTP/1) or `:path` (HTTP/2).
    pub target: String,
    /// HTTP/1 only: the head, byte for byte.
    pub head: Vec<u8>,
    /// In the order received. HTTP/2: regular headers only, in the `h2` crate's order.
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Seen {
    /// The head's header lines, without the request line and the blank line.
    pub fn lines(&self) -> Vec<String> {
        let head = String::from_utf8_lossy(&self.head);
        head.split("\r\n").skip(1).filter(|l| !l.is_empty()).map(str::to_string).collect()
    }

    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_slice())
    }
}

#[derive(Clone)]
struct Shared {
    seen: Arc<Mutex<Vec<Seen>>>,
    /// The HTTP/1 response, as bytes, sent to every request.
    response: Arc<Mutex<Vec<u8>>>,
    connections: Arc<AtomicUsize>,
    /// What a request for a path with `held` in it waits for: one release each.
    gate: Arc<tokio::sync::Semaphore>,
}

impl Shared {
    fn new() -> Shared {
        Shared {
            seen: Arc::default(),
            response: Arc::new(Mutex::new(OK_RESPONSE.to_vec())),
            connections: Arc::default(),
            gate: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }

    /// Waits for a release when `path` is one that is held (`/held…`, `/early-held…`).
    async fn hold(&self, path: &str) {
        if path.starts_with("/held") || path.starts_with("/early-held") {
            self.gate.acquire().await.expect("the gate is never closed").forget();
        }
    }
}

fn listen() -> (TcpListener, SocketAddr) {
    let std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std.set_nonblocking(true).unwrap();
    let addr = std.local_addr().unwrap();
    (TcpListener::from_std(std).unwrap(), addr)
}

/// What a path asks of an origin: `/slow…` is answered after half a second, `/hang…` never.
/// (Over HTTP/2 there is also `/held…`, answered when the test says so: [`TlsOrigin::release`].)
async fn delay_for(target: &str) {
    if target.starts_with("/slow") {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    } else if target.starts_with("/hang") {
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

/// Serves HTTP/1 requests on one connection until it closes, recording each. Returns how
/// many requests arrived.
async fn serve_h1<IO: AsyncRead + AsyncWrite + Unpin>(io: IO, shared: Shared) -> usize {
    let mut io = BufReader::new(io);
    let mut served = 0;
    loop {
        let head = match http1::read_request_head(&mut io).await {
            Ok(head) => head,
            Err(HeadError::Closed) => return served,
            Err(_) => {
                let _ = io.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
                return served;
            }
        };
        served += 1;
        let mut body = Vec::new();
        let mut reader = BodyReader::new(&mut io, http1::request_framing(&head));
        loop {
            match reader.chunk().await {
                Ok(Some(chunk)) => body.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(_) => return served,
            }
        }
        shared.seen.lock().unwrap().push(Seen {
            version: format!("HTTP/1.{}", head.version),
            method: head.method.clone(),
            target: head.target.clone(),
            head: head.raw.clone(),
            headers: head.headers.iter().map(|h| (h.name.clone(), h.value.clone())).collect(),
            body,
        });
        delay_for(&head.target).await;
        let response = shared.response.lock().unwrap().clone();
        if io.write_all(&response).await.is_err() || io.flush().await.is_err() {
            return served;
        }
    }
}

/// A plain HTTP/1 origin that keeps each request head as the bytes it received.
pub struct RawOrigin {
    pub addr: SocketAddr,
    shared: Shared,
}

impl RawOrigin {
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// `127.0.0.1:port`, as a `Host` header would carry it.
    pub fn authority(&self) -> String {
        self.addr.to_string()
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }

    /// How many TCP connections were accepted.
    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }

    /// From now on every request is answered with exactly these bytes.
    pub fn respond_with(&self, raw: impl Into<Vec<u8>>) {
        *self.shared.response.lock().unwrap() = raw.into();
    }
}

pub fn origin_raw_h1() -> RawOrigin {
    let (listener, addr) = listen();
    let shared = Shared::new();
    let accept = shared.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            accept.connections.fetch_add(1, Ordering::SeqCst);
            let shared = accept.clone();
            tokio::spawn(async move {
                serve_h1(tcp, shared).await;
            });
        }
    });
    RawOrigin { addr, shared }
}

/// A TLS origin with a certificate (for `localhost` and `127.0.0.1`) from a test CA of its
/// own, speaking whatever of `h2` and `http/1.1` it was started with.
pub struct TlsOrigin {
    pub addr: SocketAddr,
    /// The test CA's certificate: what a client must trust to talk to this origin.
    pub root_pem: String,
    shared: Shared,
    handshakes: Arc<AtomicUsize>,
    idle: Arc<AtomicUsize>,
}

impl TlsOrigin {
    pub fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.addr.port())
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }

    /// How many TLS handshakes completed.
    pub fn handshakes(&self) -> usize {
        self.handshakes.load(Ordering::SeqCst)
    }

    /// How many connections completed a TLS handshake and closed without a request: that
    /// is what the proxy's ALPN probe looks like from the site.
    pub fn idle_handshakes(&self) -> usize {
        self.idle.load(Ordering::SeqCst)
    }

    /// `127.0.0.1:port`.
    pub fn authority(&self) -> String {
        self.addr.to_string()
    }

    /// From now on every HTTP/1 request is answered with exactly these bytes.
    pub fn respond_with(&self, raw: impl Into<Vec<u8>>) {
        *self.shared.response.lock().unwrap() = raw.into();
    }

    /// Lets one request that is held go on: over HTTP/2 a request for `/held…` is answered
    /// only then (its body read before), one for `/early-held…` likewise (its body unread).
    /// A release before the request has come is kept for it.
    pub fn release(&self) {
        self.shared.gate.add_permits(1);
    }
}

/// A server configuration with a certificate for `localhost` and `127.0.0.1` from a new
/// test CA, and that CA's certificate.
pub fn test_server_config(alpn: &[&str]) -> (ServerConfig, String) {
    test_server_config_for(alpn, &["localhost", "127.0.0.1"])
}

/// [`test_server_config`] with a certificate for `names` (wildcards may be among them).
pub fn test_server_config_for(alpn: &[&str], names: &[&str]) -> (ServerConfig, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    // A name of its own for each: two roots of one name and different keys cannot be told
    // apart by a client that is given both.
    static MADE: AtomicUsize = AtomicUsize::new(0);
    ca.distinguished_name.push(DnType::CommonName, format!("geist test origin CA {}", MADE.fetch_add(1, Ordering::SeqCst)));
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca, ca_key);

    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(names.iter().map(|name| name.to_string()).collect::<Vec<_>>()).unwrap();
    let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();

    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    (config, root_pem)
}

pub fn origin_tls(alpn: &[&str]) -> TlsOrigin {
    origin_tls_on(listen(), alpn)
}

/// A TLS origin on 127.0.0.1 whose certificate is for `names` (and nothing else): a site
/// that is reached by a name a test makes up, which only a DNS rule resolves.
pub fn origin_tls_for(alpn: &[&str], names: &[&str]) -> TlsOrigin {
    origin_tls_with(listen(), test_server_config_for(alpn, names))
}

/// Two TLS origins on one port number: the first on `127.0.0.1`, the second on `[::1]`.
/// Both loopback; which of them a request reached tells which address was connected to.
pub fn origin_tls_pair(alpn: &[&str]) -> (TlsOrigin, TlsOrigin) {
    origin_tls_pair_for(alpn, &["localhost", "127.0.0.1"])
}

/// [`origin_tls_pair`] with certificates for `names`.
pub fn origin_tls_pair_for(alpn: &[&str], names: &[&str]) -> (TlsOrigin, TlsOrigin) {
    for _ in 0..50 {
        let (v4, addr) = listen();
        let Ok(v6) = std::net::TcpListener::bind(("::1", addr.port())) else { continue };
        v6.set_nonblocking(true).unwrap();
        let v6_addr = v6.local_addr().unwrap();
        return (origin_tls_with((v4, addr), test_server_config_for(alpn, names)), origin_tls_with((TcpListener::from_std(v6).unwrap(), v6_addr), test_server_config_for(alpn, names)));
    }
    panic!("no port free on both 127.0.0.1 and ::1");
}

fn origin_tls_on((listener, addr): (TcpListener, SocketAddr), alpn: &[&str]) -> TlsOrigin {
    origin_tls_with((listener, addr), test_server_config(alpn))
}

fn origin_tls_with((listener, addr): (TcpListener, SocketAddr), (config, root_pem): (ServerConfig, String)) -> TlsOrigin {
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let shared = Shared::new();
    let handshakes = Arc::new(AtomicUsize::new(0));
    let idle = Arc::new(AtomicUsize::new(0));
    let (accept, counted, idle_counted) = (shared.clone(), handshakes.clone(), idle.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            accept.connections.fetch_add(1, Ordering::SeqCst);
            let (acceptor, shared, counted, idle) = (acceptor.clone(), accept.clone(), counted.clone(), idle_counted.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                counted.fetch_add(1, Ordering::SeqCst);
                let served = if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                    serve_h2(tls, shared).await
                } else {
                    serve_h1(tls, shared).await
                };
                if served == 0 {
                    idle.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    TlsOrigin { addr, root_pem, shared, handshakes, idle }
}

/// Serves HTTP/2 on one connection: every request is recorded and answered `200 ok`.
/// Returns how many requests arrived.
async fn serve_h2<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io: IO, shared: Shared) -> usize {
    let Ok(mut conn) = h2::server::handshake(io).await else { return 0 };
    let mut served = 0;
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        served += 1;
        let shared = shared.clone();
        tokio::spawn(async move {
            let (parts, mut recv) = request.into_parts();
            // `/early…` is answered at once, without a byte of the request body being read.
            if parts.uri.path().starts_with("/early") {
                shared.hold(parts.uri.path()).await;
                let response = http::Response::builder().status(413).body(()).unwrap();
                if let Ok(mut send) = respond.send_response(response, false) {
                    let _ = send.send_data(Bytes::from_static(b"too much"), true);
                }
                return;
            }
            let mut body = Vec::new();
            while let Some(Ok(chunk)) = recv.data().await {
                let _ = recv.flow_control().release_capacity(chunk.len());
                body.extend_from_slice(&chunk);
            }
            shared.seen.lock().unwrap().push(Seen {
                version: "HTTP/2.0".to_string(),
                method: parts.method.to_string(),
                target: parts.uri.path_and_query().map(|p| p.to_string()).unwrap_or_default(),
                head: Vec::new(),
                headers: parts.headers.iter().map(|(n, v)| (n.to_string(), v.as_bytes().to_vec())).collect(),
                body: body.clone(),
            });
            let echo = body;
            shared.hold(parts.uri.path()).await;
            delay_for(parts.uri.path()).await;
            let response = http::Response::builder().status(200).header("content-type", "text/plain").body(()).unwrap();
            // `/echo…` gets its own body back; everything else `ok`.
            let mut answer = if parts.uri.path().starts_with("/echo") { Bytes::from(echo) } else { Bytes::from_static(b"ok") };
            // `/trailers…` ends with trailers, as gRPC does.
            let trailers = parts.uri.path().starts_with("/trailers");
            if let Ok(mut send) = respond.send_response(response, false) {
                while !answer.is_empty() {
                    send.reserve_capacity(answer.len());
                    match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                        Some(Ok(n)) if n > 0 => {
                            if send.send_data(answer.split_to(n.min(answer.len())), false).is_err() {
                                return;
                            }
                        }
                        Some(Ok(_)) => {}
                        _ => return,
                    }
                }
                if trailers {
                    let mut map = http::HeaderMap::new();
                    map.insert("grpc-status", http::HeaderValue::from_static("0"));
                    map.insert("grpc-message", http::HeaderValue::from_static("fine"));
                    let _ = send.send_trailers(map);
                } else {
                    let _ = send.send_data(Bytes::new(), true);
                }
            }
        });
    }
    served
}

/// An upstream HTTP proxy: tunnels `CONNECT`, forwards absolute-form requests, and keeps
/// the head of everything it was asked.
pub struct FakeProxy {
    pub addr: SocketAddr,
    heads: Arc<Mutex<Vec<String>>>,
}

impl FakeProxy {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The heads of the requests made to the proxy itself, as text.
    pub fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }

    /// The request lines of those heads.
    pub fn request_lines(&self) -> Vec<String> {
        self.heads().iter().map(|h| h.lines().next().unwrap_or_default().to_string()).collect()
    }
}

pub fn fake_http_proxy() -> FakeProxy {
    let (listener, addr) = listen();
    let heads: Arc<Mutex<Vec<String>>> = Arc::default();
    let record = heads.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(proxy_connection(tcp, record.clone()));
        }
    });
    FakeProxy { addr, heads }
}

async fn proxy_connection(tcp: TcpStream, heads: Arc<Mutex<Vec<String>>>) {
    let mut client = BufReader::new(tcp);
    let Ok(head) = http1::read_request_head(&mut client).await else { return };
    heads.lock().unwrap().push(String::from_utf8_lossy(&head.raw).into_owned());

    if head.method == "CONNECT" {
        let Ok(mut site) = TcpStream::connect(&head.target).await else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return;
        };
        if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut site).await;
        return;
    }

    // `GET http://host:port/path HTTP/1.1`: sent on to host:port in origin form, then the
    // two sides are joined. One request per connection is all the tests need.
    let Some(rest) = head.target.strip_prefix("http://") else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return;
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let Ok(mut site) = TcpStream::connect(authority).await else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };
    let mut out = format!("{} {path} HTTP/1.1\r\n", head.method).into_bytes();
    let first_line_end = head.raw.windows(2).position(|w| w == b"\r\n").map_or(0, |p| p + 2);
    out.extend_from_slice(&head.raw[first_line_end..]);
    if site.write_all(&out).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut site).await;
}

/// An origin that answers every request with `first`, then waits to be released, then
/// sends `rest` and closes.
pub struct GatedOrigin {
    pub addr: SocketAddr,
    release: Arc<tokio::sync::Notify>,
}

impl GatedOrigin {
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// Lets one waiting response go on.
    pub fn release(&self) {
        self.release.notify_one();
    }
}

pub fn origin_gated(first: Vec<u8>, rest: Vec<u8>) -> GatedOrigin {
    let (listener, addr) = listen();
    let release = Arc::new(tokio::sync::Notify::new());
    let gate = release.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (first, rest, gate) = (first.clone(), rest.clone(), gate.clone());
            tokio::spawn(async move {
                let mut io = BufReader::new(tcp);
                if http1::read_request_head(&mut io).await.is_err() {
                    return;
                }
                if io.write_all(&first).await.is_err() {
                    return;
                }
                gate.notified().await;
                let _ = io.write_all(&rest).await;
                let _ = io.shutdown().await;
            });
        }
    });
    GatedOrigin { addr, release }
}

/// A proxy under test, with its CA and its session in a temporary directory.
pub struct TestProxy {
    pub addr: SocketAddr,
    pub running: Option<RunningProxy>,
    pub tmp: tempfile::TempDir,
}

/// A configuration that keeps everything inside `dir`: free ports, no SOCKS, no control
/// socket, the ALPN probe on.
pub fn test_config(dir: &std::path::Path) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        socks: None,
        ca_dir: dir.join("ca"),
        session_dir: dir.join("session"),
        upstream: UpstreamConfig { connect_timeout: std::time::Duration::from_secs(5), ..UpstreamConfig::default() },
        passthrough: Vec::new(),
        focus: Vec::new(),
        probe: Probe::Rustls,
        control: Control::Off,
        limits: geist_core::Limits::default(),
        local_targets: geist_core::LocalTargets::default(),
        api: None,
        bridge: None,
        rules: None,
        breakpoint_timeout: None,
        wireguard: None,
        quic: geist_core::QuicConfig::default(),
        auto_save: Default::default(),
        mirror: None,
        reverse: Vec::new(),
        forward: Vec::new(),
        allow: Vec::new(),
    }
}

pub async fn start_proxy(configure: impl FnOnce(&mut Config)) -> TestProxy {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path());
    configure(&mut cfg);
    let running = Proxy::start(cfg).await.unwrap();
    TestProxy { addr: running.http_addr(), running: Some(running), tmp }
}

impl Drop for TestProxy {
    /// Stops the proxy and waits until its connections are gone, before the directory
    /// their records are written to is removed (the fields are dropped after this): a
    /// connection that ends later would complain on stderr of files it cannot write.
    fn drop(&mut self) {
        let Some(running) = self.running.take() else { return };
        match tokio::runtime::Handle::try_current() {
            // Waiting inside `drop` takes a runtime with more than one thread.
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| {
                    let _ = handle.block_on(tokio::time::timeout(std::time::Duration::from_secs(5), running.stop()));
                });
            }
            _ => drop(running),
        }
    }
}

impl TestProxy {
    pub fn running(&self) -> &RunningProxy {
        self.running.as_ref().unwrap()
    }

    pub fn session_dir(&self) -> std::path::PathBuf {
        self.running().session().dir().to_path_buf()
    }

    pub fn reader(&self) -> SessionReader {
        Session::open(&self.session_dir()).unwrap()
    }

    /// The CA certificate clients of this proxy must trust.
    pub fn ca_pem(&self) -> String {
        std::fs::read_to_string(self.tmp.path().join("ca").join("ca.pem")).unwrap()
    }

    /// The index once `n` exchanges and tunnels have ended (an exchange is written out when
    /// it ends, which may be a moment after the client has its answer; until then the reader
    /// shows it as `unfinished`, and those are waited for here). Panics after ten seconds.
    pub async fn entries(&self, n: usize) -> Vec<IndexEntry> {
        let reader = self.reader();
        let ended = || -> Vec<IndexEntry> { reader.entries().unwrap().into_iter().filter(|e| e.json.get("unfinished").is_none()).collect() };
        for _ in 0..200 {
            let entries = ended();
            if entries.len() >= n {
                assert_eq!(entries.len(), n, "more index lines than expected: {entries:#?}");
                return entries;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the session has {} ended lines, expected {n}: {:#?}", ended().len(), reader.entries().unwrap());
    }

    /// A TCP connection to the proxy's HTTP port.
    pub async fn connect(&self) -> BufReader<TcpStream> {
        BufReader::new(TcpStream::connect(self.addr).await.unwrap())
    }
}

/// A response as a raw client read it.
#[derive(Debug)]
pub struct RawResponse {
    pub status: u16,
    /// The head as text, as received.
    pub head: String,
    pub headers: Vec<Header>,
    /// De-chunked.
    pub body: Vec<u8>,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<String> {
        http1::header(&self.headers, name).map(|v| String::from_utf8_lossy(v).into_owned())
    }
}

/// Reads one response head off a connection.
pub async fn read_response_head<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> std::io::Result<(ResponseHead, String)> {
    let mut raw = Vec::new();
    loop {
        let before = raw.len();
        if r.read_until(b'\n', &mut raw).await? == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, format!("closed inside a response head: {:?}", String::from_utf8_lossy(&raw))));
        }
        if raw.len() - before <= 2 && before > 0 {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut res = httparse::Response::new(&mut headers);
    res.parse(&raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    let head = ResponseHead {
        status: res.code.unwrap_or(0),
        reason: res.reason.unwrap_or_default().to_string(),
        version: res.version.unwrap_or(1),
        headers: res.headers.iter().map(|h| Header::new(h.name, h.value)).collect(),
    };
    Ok((head, String::from_utf8_lossy(&raw).into_owned()))
}

/// Reads one whole response to a `method` request off a connection.
pub async fn read_response<R: AsyncRead + Unpin>(r: &mut BufReader<R>, method: &str) -> std::io::Result<RawResponse> {
    let (head, text) = read_response_head(r).await?;
    let mut body = Vec::new();
    let mut reader = BodyReader::new(&mut *r, http1::response_framing(method, &head));
    while let Some(chunk) = reader.chunk().await? {
        body.extend_from_slice(&chunk);
    }
    Ok(RawResponse { status: head.status, head: text, headers: head.headers, body })
}

/// Writes `request` on a new connection to `addr` and reads one response.
pub async fn raw_exchange(addr: SocketAddr, method: &str, request: &[u8]) -> RawResponse {
    let mut io = BufReader::new(TcpStream::connect(addr).await.unwrap());
    io.write_all(request).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(20), read_response(&mut io, method)).await.expect("no response in 20 s").unwrap()
}

/// Everything the peer sends until it closes (or resets).
pub async fn read_to_close<R: AsyncRead + Unpin>(r: &mut R) -> Vec<u8> {
    let mut all = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(20), r.read(&mut buf)).await.expect("peer neither sends nor closes") {
            Ok(0) | Err(_) => return all,
            Ok(n) => all.extend_from_slice(&buf[..n]),
        }
    }
}

/// A site that speaks first, as an SMTP, IMAP or FTP server does: it sends `banner` to
/// whoever connects (nothing when it is empty), answers a request head with a small `200`,
/// and keeps, connection by connection, every byte it is sent.
pub struct SpeakingSite {
    pub addr: SocketAddr,
    received: Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>>,
}

impl SpeakingSite {
    /// What each connection sent, in the order they were accepted.
    pub fn received(&self) -> Vec<Vec<u8>> {
        self.received.lock().unwrap().iter().map(|bytes| bytes.lock().unwrap().clone()).collect()
    }

    /// Waits until the site has had `n` connections and `done` holds of what they sent.
    pub async fn until(&self, n: usize, done: impl Fn(&[Vec<u8>]) -> bool) -> Vec<Vec<u8>> {
        for _ in 0..500 {
            let got = self.received();
            if got.len() == n && done(&got) {
                return got;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the site never got what was expected: {:?}", self.received());
    }
}

pub async fn speaking_site(banner: &'static [u8]) -> SpeakingSite {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received: Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>> = Arc::default();
    let all = received.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let mine = Arc::new(Mutex::new(Vec::new()));
            all.lock().unwrap().push(mine.clone());
            tokio::spawn(async move {
                if !banner.is_empty() && tcp.write_all(banner).await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 16 * 1024];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    let head_done = {
                        let mut got = mine.lock().unwrap();
                        got.extend_from_slice(&buf[..n]);
                        got.windows(4).any(|w| w == b"\r\n\r\n")
                    };
                    if head_done {
                        let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                        return;
                    }
                }
            });
        }
    });
    SpeakingSite { addr, received }
}

/// A SOCKS5 connection to `target` by its address, once the proxy has said it is made.
pub async fn socks_by_address(socks: SocketAddr, target: SocketAddr) -> TcpStream {
    let SocketAddr::V4(target) = target else { panic!("an IPv4 target") };
    let mut tcp = TcpStream::connect(socks).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut choice = [0u8; 2];
    tcp.read_exact(&mut choice).await.unwrap();
    assert_eq!(choice, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    tcp.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], [5, 0], "the SOCKS5 connect was refused: {reply:?}");
    tcp
}

/// Bytes that look random and are the same on every run.
pub fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Sends `CONNECT authority` to the proxy and returns the connection once the tunnel is up.
pub async fn connect_through(proxy: SocketAddr, authority: &str) -> TcpStream {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        tokio::time::timeout(std::time::Duration::from_secs(10), tcp.read_exact(&mut byte)).await.expect("no answer to CONNECT").unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&head));
    tcp
}

/// A TLS handshake as a client that trusts only `roots_pem`, names the server
/// `server_name` (a DNS name or an IP) and offers `alpn`.
pub async fn tls_connect<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    roots_pem: &str,
    server_name: &str,
    alpn: &[&str],
) -> std::io::Result<tokio_rustls::client::TlsStream<IO>> {
    tls_connect_as(io, roots_pem, server_name, alpn, true).await
}

async fn tls_connect_as<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    roots_pem: &str,
    server_name: &str,
    alpn: &[&str],
    sni: bool,
) -> std::io::Result<tokio_rustls::client::TlsStream<IO>> {
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(roots_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    config.enable_sni = sni;
    let name = ServerName::try_from(server_name.to_string()).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, io).await
}

/// [`tls_connect`] by a client that names no server in its ClientHello and still checks
/// the certificate against `server_name`: an old client, or an app with a TLS stack of
/// its own.
pub async fn tls_connect_without_sni<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    roots_pem: &str,
    server_name: &str,
    alpn: &[&str],
) -> std::io::Result<tokio_rustls::client::TlsStream<IO>> {
    tls_connect_as(io, roots_pem, server_name, alpn, false).await
}

/// A `wreq` client, as a program pointed at the proxy: every request goes through
/// `proxy_url`, and only `roots_pem` is trusted.
pub fn proxied_client(proxy_url: &str, roots_pem: &str, http2_only: bool) -> wreq::Client {
    let store = wreq::tls::trust::CertStore::builder().add_stack_pem_certs(roots_pem.as_bytes()).build().unwrap();
    let builder = wreq::Client::builder()
        .proxy(wreq::Proxy::all(proxy_url).unwrap())
        .tls_cert_store(store)
        .timeout(std::time::Duration::from_secs(20));
    let builder = if http2_only { builder.http2_only() } else { builder.http1_only() };
    builder.build().unwrap()
}

/// An origin that answers the first request on a connection with `101 Switching Protocols`
/// and from then on sends back whatever it receives. With `tls`, behind a certificate of a
/// test CA (`root_pem`).
pub struct EchoOrigin {
    pub addr: SocketAddr,
    pub root_pem: String,
    heads: Arc<Mutex<Vec<String>>>,
}

impl EchoOrigin {
    /// The request heads received, as text.
    pub fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

pub fn origin_upgrade_echo(tls: bool) -> EchoOrigin {
    let (config, root_pem) = test_server_config(&["http/1.1"]);
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let (listener, addr) = listen();
    let heads: Arc<Mutex<Vec<String>>> = Arc::default();
    let record = heads.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, record) = (acceptor.clone(), record.clone());
            tokio::spawn(async move {
                if tls {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        echo_after_upgrade(tls, record).await;
                    }
                } else {
                    echo_after_upgrade(tcp, record).await;
                }
            });
        }
    });
    EchoOrigin { addr, root_pem, heads }
}

async fn echo_after_upgrade<IO: AsyncRead + AsyncWrite + Unpin>(io: IO, heads: Arc<Mutex<Vec<String>>>) {
    let mut io = BufReader::new(io);
    let Ok(head) = http1::read_request_head(&mut io).await else { return };
    heads.lock().unwrap().push(String::from_utf8_lossy(&head.raw).into_owned());
    if io.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.is_err() {
        return;
    }
    let mut buf = vec![0u8; 4096];
    loop {
        match io.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if io.write_all(&buf[..n]).await.is_err() || io.flush().await.is_err() {
                    return;
                }
            }
        }
    }
}
