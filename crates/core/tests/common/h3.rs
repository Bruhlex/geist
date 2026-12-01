//! HTTP/3 for the tests: a `quinn` + `h3` client that trusts a CA it is given (the proxy's,
//! or a test site's), sockets that tap or hold back what such a client sends, and HTTP/3
//! "sites" on loopback UDP. Nothing leaves 127.0.0.1.
#![allow(dead_code)]

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

pub type SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The TLS side of a QUIC client that trusts the certificates of `roots_pem` and nothing
/// else, and offers `h3`.
pub fn tls_client(roots_pem: &str) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(roots_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls
}

pub fn client_config(tls: rustls::ClientConfig) -> quinn::ClientConfig {
    let mut config = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    config.transport_config(Arc::new(transport));
    config
}

/// A QUIC client on a loopback UDP socket of its own, trusting `roots_pem`.
pub fn loopback_client(roots_pem: &str) -> quinn::Endpoint {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config(tls_client(roots_pem)));
    endpoint
}

/// A QUIC client whose socket is `socket` (a phone's, a tap), trusting `roots_pem`.
pub fn client_on(socket: Arc<dyn quinn::AsyncUdpSocket>, roots_pem: &str) -> quinn::Endpoint {
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), None, socket, Arc::new(quinn::TokioRuntime)).unwrap();
    endpoint.set_default_client_config(client_config(tls_client(roots_pem)));
    endpoint
}

/// HTTP/3 on a QUIC connection: what requests are sent with. The connection is driven
/// beside it until it ends.
pub async fn session(conn: quinn::Connection) -> SendRequest {
    let (mut driver, send) = tokio::time::timeout(Duration::from_secs(10), h3::client::new(h3_quinn::Connection::new(conn)))
        .await
        .expect("no HTTP/3 session within 10 s")
        .expect("no HTTP/3 session");
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    send
}

/// A response as the client got it.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    /// Informational responses that came before it (status, headers).
    pub informational: Vec<(u16, http::HeaderMap)>,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
    pub trailers: Option<http::HeaderMap>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
    }
}

/// One request and its whole response, within 20 seconds.
pub async fn request(send: &mut SendRequest, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<Response, String> {
    tokio::time::timeout(Duration::from_secs(20), request_unbounded(send, method, url, headers, body)).await.map_err(|_| "no response within 20 s".to_string())?
}

async fn request_unbounded(send: &mut SendRequest, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<Response, String> {
    let mut builder = http::Request::builder().method(method).uri(url);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut stream = send.send_request(builder.body(()).unwrap()).await.map_err(|e| format!("send_request: {e}"))?;
    if !body.is_empty() {
        stream.send_data(Bytes::copy_from_slice(body)).await.map_err(|e| format!("send_data: {e}"))?;
    }
    stream.finish().await.map_err(|e| format!("finish: {e}"))?;
    let mut informational = Vec::new();
    let head = loop {
        let head = stream.recv_response().await.map_err(|e| format!("recv_response: {e}"))?;
        if head.status().is_informational() {
            informational.push((head.status().as_u16(), head.headers().clone()));
            continue;
        }
        break head;
    };
    let mut got = Vec::new();
    while let Some(mut piece) = stream.recv_data().await.map_err(|e| format!("recv_data: {e}"))? {
        while piece.has_remaining() {
            let chunk = piece.chunk().to_vec();
            piece.advance(chunk.len());
            got.extend_from_slice(&chunk);
        }
    }
    let trailers = stream.recv_trailers().await.map_err(|e| format!("recv_trailers: {e}"))?;
    Ok(Response { status: head.status().as_u16(), informational, headers: head.headers().clone(), body: got, trailers })
}

pub async fn get(send: &mut SendRequest, url: &str) -> Response {
    request(send, "GET", url, &[("user-agent", CHROME_UA)], b"").await.unwrap_or_else(|e| panic!("GET {url}: {e}"))
}

pub const CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

// ---------------------------------------------------------------------------------------
// Sockets that see what a client sends.

/// Always writable.
#[derive(Debug)]
struct Writable;

impl quinn::UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A real loopback socket that keeps a copy of every datagram sent on it.
#[derive(Debug)]
pub struct Tap {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    pub sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Tap {
    pub fn new() -> Arc<Tap> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let inner = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket).unwrap();
        Arc::new(Tap { inner, sent: Arc::default() })
    }
}

impl quinn::AsyncUdpSocket for Tap {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let sent = self.inner.try_send(transmit);
        if sent.is_ok() {
            let size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
            self.sent.lock().unwrap().extend(transmit.contents.chunks(size).map(<[u8]>::to_vec));
        }
        sent
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [io::IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta]) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

/// A socket that sends nothing: it keeps what the client would have sent. Nothing ever
/// arrives on it.
#[derive(Debug, Default)]
pub struct Capture {
    pub kept: Mutex<Vec<Vec<u8>>>,
}

impl quinn::AsyncUdpSocket for Capture {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        self.kept.lock().unwrap().extend(transmit.contents.chunks(size).map(<[u8]>::to_vec));
        Ok(())
    }

    fn poll_recv(&self, _: &mut Context, _: &mut [io::IoSliceMut<'_>], _: &mut [quinn::udp::RecvMeta]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:9".parse().unwrap())
    }
}

/// The first datagram of `n` new QUIC connections to `to` named `name`, as a client that
/// trusts `roots_pem` sends it — and nothing else of them: none of these connections is
/// ever gone on with.
pub async fn first_initials(n: usize, to: SocketAddr, name: &str, roots_pem: &str) -> Vec<Vec<u8>> {
    let capture = Arc::new(Capture::default());
    let endpoint = client_on(capture.clone(), roots_pem);
    let mut connecting = Vec::new();
    for _ in 0..n {
        connecting.push(endpoint.connect(to, name).unwrap());
    }
    for _ in 0..200 {
        // One datagram per connection: quinn's ClientHello fits in its first Initial.
        let firsts: Vec<Vec<u8>> = {
            let kept = capture.kept.lock().unwrap();
            let mut seen = std::collections::HashSet::new();
            kept.iter().filter(|d| seen.insert(geist_fingerprint::quic::version_and_dcid(d).map(|(_, dcid)| dcid.to_vec()))).cloned().collect()
        };
        if firsts.len() >= n {
            drop(connecting);
            endpoint.close(0u32.into(), b"");
            return firsts;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the client sent no first Initial for every connection");
}

/// The ClientHello the client put in its first Initial datagrams, put together the way a
/// reader of the wire does it.
pub fn hello_of(datagrams: &[Vec<u8>]) -> Vec<u8> {
    use geist_fingerprint::quic;
    let (version, dcid) = quic::version_and_dcid(&datagrams[0]).expect("not a long header");
    let keys = quic::initial_keys(version, dcid).expect("no keys");
    let mut assembler = quic::CryptoAssembler::new();
    for datagram in datagrams {
        let Ok(packets) = quic::open_initial(datagram, &keys) else { continue };
        for packet in &packets {
            for (offset, data) in packet.crypto() {
                assembler.push(offset, data);
            }
        }
        if let Some(hello) = assembler.client_hello() {
            return hello;
        }
    }
    panic!("no whole ClientHello in the client's datagrams");
}

fn varint(v: u64) -> Vec<u8> {
    match v {
        0..64 => vec![v as u8],
        64..16384 => (0x4000 | v as u16).to_be_bytes().to_vec(),
        16384..0x4000_0000 => (0x8000_0000 | v as u32).to_be_bytes().to_vec(),
        _ => (0xc000_0000_0000_0000 | v).to_be_bytes().to_vec(),
    }
}

/// A CRYPTO frame.
pub fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x06];
    frame.extend(varint(offset));
    frame.extend(varint(data.len() as u64));
    frame.extend_from_slice(data);
    frame
}

/// A client's Initial of QUIC version 1 to connection ID `dcid` carrying `frames`, padded
/// with PADDING frames to `size` bytes (when it is shorter), protected as a client protects
/// it: what a client that is not one (a flood) sends, built here with the keys anyone can
/// derive.
pub fn seal_initial(dcid: &[u8], frames: &[u8], size: usize) -> Vec<u8> {
    use ring::aead::quic::{AES_128, HeaderProtectionKey};
    use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let keys = geist_fingerprint::quic::initial_keys(geist_fingerprint::quic::VERSION_1, dcid).unwrap();
    let pn_len = 4;
    let mut packet = vec![0xc0 | (pn_len as u8 - 1)];
    packet.extend(geist_fingerprint::quic::VERSION_1.to_be_bytes());
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(dcid);
    packet.push(0); // no source connection ID
    packet.push(0); // no token
    let header = packet.len() + 2 + pn_len;
    let mut payload = frames.to_vec();
    if header + payload.len() + 16 < size {
        payload.resize(size - header - 16, 0);
    }
    packet.extend((0x4000 | (pn_len + payload.len() + 16) as u16).to_be_bytes());
    let pn_at = packet.len();
    packet.extend([0u8; 4]);
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).unwrap());
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(keys.iv), Aad::from(&packet[..]), &mut payload).unwrap();
    packet.extend(payload);
    let mask = HeaderProtectionKey::new(&AES_128, &keys.hp).unwrap().new_mask(&packet[pn_at + 4..pn_at + 20]).unwrap();
    packet[0] ^= mask[0] & 0x0f;
    for (byte, m) in packet[pn_at..pn_at + pn_len].iter_mut().zip(&mask[1..]) {
        *byte ^= m;
    }
    packet
}

/// A ClientHello a QUIC client sends for `name` with ALPN `h3`, from a real client's first
/// Initial (`quinn`'s, to an address that is never sent to).
pub async fn quic_hello(name: &str, roots_pem: &str) -> Vec<u8> {
    hello_of(&first_initials(1, "127.0.0.1:9".parse().unwrap(), name, roots_pem).await)
}

/// `(dcid, scid)` of the long-header packet a datagram starts with.
pub fn connection_ids(datagram: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let dcid_len = usize::from(datagram[5]);
    let dcid = datagram[6..6 + dcid_len].to_vec();
    let scid_len = usize::from(datagram[6 + dcid_len]);
    let scid = datagram[7 + dcid_len..7 + dcid_len + scid_len].to_vec();
    (dcid, scid)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------------------
// Sites.

/// A test CA and a leaf from it for `localhost` and `127.0.0.1`: the chain, the key, and
/// the CA's certificate.
pub fn test_leaf() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String) {
    test_leaf_for(&["localhost", "127.0.0.1"])
}

/// [`test_leaf`] for `names`.
pub fn test_leaf_for(names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    static MADE: AtomicUsize = AtomicUsize::new(0);
    ca.distinguished_name.push(DnType::CommonName, format!("geist test HTTP/3 site CA {}", MADE.fetch_add(1, Ordering::SeqCst)));
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(names.iter().map(|name| name.to_string()).collect::<Vec<_>>()).unwrap();
    let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
    (vec![leaf_cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())), root_pem)
}

/// One request as an HTTP/3 site got it.
#[derive(Debug, Clone)]
pub struct H3Seen {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
    pub trailers: Vec<(String, Vec<u8>)>,
}

/// An HTTP/3 site on a loopback UDP port: `quinn` + `h3` with a certificate of a test CA of
/// its own. Every request is recorded and answered `200 ok` (`/echo…` with its own body,
/// `/trailers…` with trailers after the body, `/hints…` with a `103 Early Hints` first,
/// `/big…` with as many bytes as its query asks for, `/held…` with `first ` at once and
/// `and the rest` once the test lets it go on: [`H3Site::release`]).
pub struct H3Site {
    pub addr: SocketAddr,
    pub root_pem: String,
    seen: Arc<Mutex<Vec<H3Seen>>>,
    pub connections: Arc<AtomicUsize>,
    endpoint: quinn::Endpoint,
    gate: Arc<tokio::sync::Semaphore>,
}

impl H3Site {
    pub fn seen(&self) -> Vec<H3Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.addr.port())
    }

    /// Lets one `/held…` response go on (now, or when it comes).
    pub fn release(&self) {
        self.gate.add_permits(1);
    }
}

impl Drop for H3Site {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
    }
}

/// An HTTP/3 site. With `zero_rtt` it hands out session tickets and takes 0-RTT data, as
/// many real sites do.
pub fn h3_site(zero_rtt: bool) -> H3Site {
    h3_site_with(zero_rtt, test_leaf())
}

/// An HTTP/3 site whose certificate is for `names`.
pub fn h3_site_for(names: &[&str]) -> H3Site {
    h3_site_with(false, test_leaf_for(names))
}

fn h3_site_with(zero_rtt: bool, (chain, key, root_pem): (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String)) -> H3Site {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if zero_rtt {
        tls.max_early_data_size = u32::MAX;
        tls.send_tls13_tickets = 2;
    }
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let endpoint = quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(crypto)), "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<H3Seen>>> = Arc::default();
    let connections = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let (accepting, record, counted, held) = (endpoint.clone(), seen.clone(), connections.clone(), gate.clone());
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            let (record, counted, held) = (record.clone(), counted.clone(), held.clone());
            tokio::spawn(async move {
                let Ok(connecting) = incoming.accept() else { return };
                let conn = match connecting.into_0rtt() {
                    Ok((conn, _)) => conn,
                    Err(connecting) => match connecting.await {
                        Ok(conn) => conn,
                        Err(_) => return,
                    },
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let Ok(mut h3) = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone())).await else { return };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let (record, held) = (record.clone(), held.clone());
                    tokio::spawn(async move {
                        let Ok((req, stream)) = resolver.resolve_request().await else { return };
                        serve_site_request(req, stream, record, held).await;
                    });
                }
            });
        }
    });
    H3Site { addr, root_pem, seen, connections, endpoint, gate }
}

async fn serve_site_request(req: http::Request<()>, stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>, record: Arc<Mutex<Vec<H3Seen>>>, gate: Arc<tokio::sync::Semaphore>) {
    let (mut send, mut recv) = stream.split();
    let mut body = Vec::new();
    while let Ok(Some(mut piece)) = recv.recv_data().await {
        while piece.has_remaining() {
            let chunk = piece.chunk().to_vec();
            piece.advance(chunk.len());
            body.extend_from_slice(&chunk);
        }
    }
    let trailers = recv.recv_trailers().await.ok().flatten().map(|t| t.iter().map(|(n, v)| (n.to_string(), v.as_bytes().to_vec())).collect()).unwrap_or_default();
    let path = req.uri().path().to_string();
    record.lock().unwrap().push(H3Seen {
        method: req.method().to_string(),
        uri: req.uri().to_string(),
        headers: req.headers().iter().map(|(n, v)| (n.to_string(), v.as_bytes().to_vec())).collect(),
        body: body.clone(),
        trailers,
    });
    if path.starts_with("/hints") {
        let hint = http::Response::builder().status(103).header("link", "</style.css>; rel=preload; as=style").body(()).unwrap();
        if send.send_response(hint).await.is_err() {
            return;
        }
    }
    let answer = if path.starts_with("/echo") {
        Bytes::from(body)
    } else if path.starts_with("/big") {
        let n: usize = req.uri().query().and_then(|q| q.parse().ok()).unwrap_or(0);
        Bytes::from(vec![b'x'; n])
    } else {
        Bytes::from_static(b"ok")
    };
    let response = http::Response::builder().status(200).header("content-type", "text/plain").header("x-site", "h3").body(()).unwrap();
    if send.send_response(response).await.is_err() {
        return;
    }
    if path.starts_with("/held") {
        if send.send_data(Bytes::from_static(b"first ")).await.is_err() {
            return;
        }
        let Ok(permit) = gate.acquire().await else { return };
        permit.forget();
        if send.send_data(Bytes::from_static(b"and the rest")).await.is_ok() {
            let _ = send.finish().await;
        }
        return;
    }
    for piece in answer.chunks(64 * 1024) {
        if send.send_data(Bytes::copy_from_slice(piece)).await.is_err() {
            return;
        }
    }
    if path.starts_with("/trailers") {
        let mut map = http::HeaderMap::new();
        map.insert("grpc-status", http::HeaderValue::from_static("0"));
        map.insert("grpc-message", http::HeaderValue::from_static("fine"));
        let _ = send.send_trailers(map).await;
    }
    let _ = send.finish().await;
}

/// A UDP site that sends back whatever it gets, to whoever sent it, and keeps it.
pub struct EchoSite {
    pub addr: SocketAddr,
    pub got: Arc<Mutex<Vec<Vec<u8>>>>,
}

pub async fn udp_echo_site() -> EchoSite {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let got: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let kept = got.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            kept.lock().unwrap().push(buf[..n].to_vec());
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    EchoSite { addr, got }
}
