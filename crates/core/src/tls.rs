//! What happens inside a tunnel (after `CONNECT` or SOCKS5): the decision whether to read
//! it, TLS termination under the proxy's CA, the ALPN probe that tells which HTTP versions
//! the site speaks, and the opaque byte copy for everything that is not read.
//!
//! Three things here dial a site without the browser-emulating client, and each says so in
//! the record or the README: the ALPN probe (one rustls handshake per host and run), opaque
//! tunnels (the bytes are the client's own), and HTTP/1 upgrades such as WebSocket (the
//! proxy's own TCP or rustls connection, recorded as `plain:tcp` / `plain:rustls`).

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::http1::{self, Header, RequestHead};
use crate::listener::{self, ConnCtx, Io, Rewind, authority_for, host_of, serve_http1, simple_response};
use crate::session::{ExchangeMeta, Outcome, Session, TunnelRecord};
use crate::{LocalTargets, Probe};

const H2: &str = "h2";
const HTTP11: &str = "http/1.1";

/// How long a client may take to say its first bytes, to send its ClientHello, and to
/// finish its TLS handshake.
const CLIENT_PATIENCE: Duration = Duration::from_secs(30);

/// How long the client of a redirected connection (a WireGuard peer's, or one asked of the
/// SOCKS port by address) may be silent before its site is dialled, to hear whether the
/// server speaks first (SMTP, IMAP, POP3, FTP, VNC, MySQL greet the client). Not at once:
/// the connection a client that speaks first is served on is the proxy's own (the upstream
/// client's), so a dial made at once would be a second TCP connection to the site, closed
/// without a byte, for nearly every connection. A client that speaks first does so within
/// milliseconds of connecting; after this wait the early dial costs that only to the rare
/// client that is slower.
const SERVER_FIRST_WAIT: Duration = Duration::from_secs(1);

/// The most that is read of a client's first flight while its ClientHello is not whole. A
/// handshake message cannot be longer than this; real ones are 0.5 to 2 KB, with
/// post-quantum key shares and a session ticket up to some 20 KB.
const MAX_HELLO: usize = 64 * 1024;
/// How often a ClientHello that should be whole by its own length and is not is looked at
/// again as more arrives. Only a client that cuts its hello into a great many records gets
/// here; without the cap it could have the same bytes parsed thousands of times.
const MAX_HELLO_TRIES: usize = 64;
/// How much of what the proxy writes first is kept for reading its ServerHello out of it.
const SERVER_FLIGHT_KEPT: usize = 8 * 1024;

pub(crate) fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    // Always ring, named explicitly: BoringSSL is linked in as well (wreq), and rustls must
    // not go looking for a process default.
    PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

fn other(text: impl Into<String>) -> io::Error {
    io::Error::other(text.into())
}

/// Whether TLS to `host` is terminated and read. A pattern matches a host exactly, or as
/// `*.suffix` any name below `suffix` (not `suffix` itself). With `focus` not empty only
/// focus hosts are read; `passthrough` always wins.
pub(crate) fn intercepts(host: &str, passthrough: &[String], focus: &[String]) -> bool {
    intercepts_any(&[host], passthrough, focus)
}

/// Whether `pattern` (an exact name, or `*.suffix`) names `host`.
pub(crate) fn pattern_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        // As bytes: where the suffix would begin need not be a character boundary of a
        // host that is not ASCII.
        Some(suffix) => {
            let (host, suffix) = (host.as_bytes(), suffix.as_bytes());
            host.len() > suffix.len() + 1
                && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                && host[host.len() - suffix.len() - 1] == b'.'
        }
        None => pattern.eq_ignore_ascii_case(host),
    }
}

/// [`intercepts`] for a connection known by several names (the address the tunnel was asked
/// for and the name in the ClientHello): one name on the passthrough list is enough to leave
/// it unread, one name in the focus is enough to make it a focus host.
pub(crate) fn intercepts_any(names: &[&str], passthrough: &[String], focus: &[String]) -> bool {
    let listed = |patterns: &[String]| names.iter().any(|name| patterns.iter().any(|pattern| pattern_matches(pattern, name)));
    !listed(passthrough) && (focus.is_empty() || listed(focus))
}

/// A connection that keeps a copy of everything read from it, for as long as it is asked
/// to: the ClientHello is read before it is known whether the tunnel is to be read at all,
/// and a tunnel that is not must reach the site with every byte the client sent.
///
/// It also keeps the beginning of what is written, for as long as it is asked to: the
/// proxy's ServerHello, for the connection's record. Both are switched off before anything
/// but the handshake passes: no request and no response is ever copied here.
struct Recording<IO> {
    io: IO,
    seen: Option<BytesMut>,
    /// Shared, so that it can be read whatever becomes of the handshake that owns the
    /// connection meanwhile.
    wrote: Option<Arc<Mutex<Vec<u8>>>>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Recording<IO> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let this = &mut *self;
        let result = Pin::new(&mut this.io).poll_read(cx, buf);
        if let (Poll::Ready(Ok(())), Some(seen)) = (&result, &mut this.seen) {
            seen.extend_from_slice(&buf.filled()[before..]);
        }
        result
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Recording<IO> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let result = Pin::new(&mut this.io).poll_write(cx, buf);
        if let (Poll::Ready(Ok(n)), Some(wrote)) = (&result, &this.wrote) {
            let mut wrote = wrote.lock().unwrap_or_else(|e| e.into_inner());
            let room = SERVER_FLIGHT_KEPT.saturating_sub(wrote.len());
            wrote.extend_from_slice(&buf[..(*n).min(room)]);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Whether an address is one a client from the network must not be taken to: this machine
/// itself (loopback, also as an IPv4-mapped IPv6 address, and every address of its own
/// interfaces: its LAN address reaches what listens on all interfaces here), link-local,
/// or unspecified. Every caller asks for a client that is not on this machine.
pub(crate) fn is_local_target(ip: IpAddr) -> bool {
    is_local_kind(ip) || is_local_target_among(ip, &own_addresses())
}

/// [`is_local_target`] with this machine's addresses given.
pub(crate) fn is_local_target_among(ip: IpAddr, own: &[IpAddr]) -> bool {
    is_local_kind(ip) || own.contains(&unmapped(ip))
}

/// An IPv4-mapped IPv6 address as the IPv4 address it is.
fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Loopback, link-local or unspecified, by the address alone.
fn is_local_kind(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local_kind(IpAddr::V4(v4)),
            None => v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

/// How long the list of this machine's addresses is used before it is read again: an
/// address that came (a new network) or went is known within that long.
const OWN_ADDRESSES_FRESH: Duration = Duration::from_secs(2);

/// The addresses of this machine's interfaces. The list is read again when it is older
/// than [`OWN_ADDRESSES_FRESH`], so at most that often however many connections ask.
fn own_addresses() -> Vec<IpAddr> {
    static OWN: Mutex<Option<(Instant, Vec<IpAddr>)>> = Mutex::new(None);
    let mut own = OWN.lock().unwrap_or_else(|e| e.into_inner());
    match &*own {
        Some((read, addrs)) if read.elapsed() < OWN_ADDRESSES_FRESH => addrs.clone(),
        _ => {
            let addrs = interface_addresses();
            *own = Some((Instant::now(), addrs.clone()));
            addrs
        }
    }
}

/// The addresses of this machine's interfaces (`getifaddrs`), whether they are up or not.
/// Empty where they are not asked (systems other than macOS).
pub(crate) fn interface_addresses() -> Vec<IpAddr> {
    #[cfg(target_os = "macos")]
    {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut list) } != 0 {
            return Vec::new();
        }
        let mut found = Vec::new();
        let mut at = list;
        while !at.is_null() {
            // Read while the list is not freed; nothing of it is kept but the addresses.
            let entry = unsafe { &*at };
            if !entry.ifa_addr.is_null() {
                match i32::from(unsafe { (*entry.ifa_addr).sa_family }) {
                    libc::AF_INET => {
                        let v4 = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                        found.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr))));
                    }
                    libc::AF_INET6 => {
                        let v6 = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
                        found.push(IpAddr::V6(std::net::Ipv6Addr::from(v6.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            at = entry.ifa_next;
        }
        unsafe { libc::freeifaddrs(list) };
        found
    }
    #[cfg(not(target_os = "macos"))]
    Vec::new()
}

/// Whether a client at `peer` may be taken to local targets under `policy`.
pub(crate) fn local_targets_allowed(policy: LocalTargets, peer: IpAddr) -> bool {
    let on_this_machine = match peer {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(v6.is_loopback(), |v4| v4.is_loopback()),
    };
    match policy {
        LocalTargets::Always => true,
        LocalTargets::Never => false,
        LocalTargets::FromLoopbackOnly => on_this_machine,
    }
}

/// How every refusal of a local target begins; the callers tell it from other failures by it.
pub(crate) const LOCAL_TARGET_REFUSED: &str = "local target refused";

pub(crate) fn local_target_refusal(target: &str) -> String {
    format!(
        "{LOCAL_TARGET_REFUSED}: {target} is this machine (loopback, or an address of its own), link-local or unspecified, \
         and a client that comes over the network is not taken to this machine's own services (--allow-local-targets lifts this)"
    )
}

/// A name that means this machine without asking a resolver.
pub(crate) fn is_localhost_name(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// Which HTTP versions each site speaks, for the life of the proxy: what the probe was
/// answered, asked once per `host:port` (connections that arrive while the answer is on its
/// way wait for it), and what sites chose for the hellos of mirrored clients. All of it is
/// forgotten when the `dns` rules change: under other rules a name may be another site.
#[derive(Default)]
pub(crate) struct AlpnCache {
    /// Whose rules what is known was learned under, and their generation then.
    resolver: Arc<crate::spoof::Resolver>,
    generation: std::sync::atomic::AtomicU64,
    sites: Mutex<HashMap<String, Arc<OnceCell<Vec<String>>>>>,
    /// The version a site chose when a mirrored client's hello offered it an ALPN list, by
    /// site and that list (the names joined by commas): the last choice seen.
    chosen: Mutex<HashMap<(String, String), crate::upstream::HttpVersion>>,
}

/// How many choices of sites are remembered. Beyond it all are forgotten, and learned anew.
const MAX_CHOSEN: usize = 4096;

impl AlpnCache {
    /// A cache of what is learned under the `dns` rules of `resolver`.
    pub fn new(resolver: Arc<crate::spoof::Resolver>) -> AlpnCache {
        let generation = std::sync::atomic::AtomicU64::new(resolver.generation());
        AlpnCache { resolver, generation, ..AlpnCache::default() }
    }

    /// Forgets everything when the rules changed since it was learned.
    fn current(&self) {
        let now = self.resolver.generation();
        if self.generation.swap(now, std::sync::atomic::Ordering::SeqCst) != now {
            self.sites.lock().unwrap_or_else(|e| e.into_inner()).clear();
            self.chosen.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    /// A site as this cache knows it: `host:port`, or, when a client chose the address `at`
    /// for it, `host@at:port` (the answer is then that address's, and kept apart).
    pub fn site(host: &str, at: &str, port: u16) -> String {
        // An address is one, however it was written.
        let canonical = |text: &str| text.parse::<IpAddr>().map_or_else(|_| text.to_ascii_lowercase(), |ip| ip.to_string());
        let (host, at) = (canonical(host), canonical(at));
        if at == host { format!("{host}:{port}") } else { format!("{host}@{at}:{port}") }
    }

    /// A probe that fails is not remembered: the next connection asks again.
    ///
    /// `at` is where to connect: `host` itself, or the address a client chose for it.
    #[allow(clippy::too_many_arguments)]
    pub async fn get(&self, resolver: &crate::spoof::Resolver, host: &str, at: &str, port: u16, via: Option<&str>, allow_local: bool, timeout: Duration) -> io::Result<Vec<String>> {
        self.current();
        let cell = {
            let mut sites = self.sites.lock().unwrap_or_else(|e| e.into_inner());
            sites.entry(AlpnCache::site(host, at, port)).or_default().clone()
        };
        cell.get_or_try_init(|| async {
            tokio::time::timeout(timeout, probe_alpn(resolver, host, at, port, via, allow_local))
                .await
                .map_err(|_| other("the ALPN probe timed out"))?
        })
        .await
        .cloned()
    }

    /// `site` (see [`AlpnCache::site`]) answered a mirrored hello that offered `offered` in
    /// `version`.
    pub fn chose(&self, site: &str, offered: &str, version: crate::upstream::HttpVersion) {
        self.current();
        let mut chosen = self.chosen.lock().unwrap_or_else(|e| e.into_inner());
        if chosen.len() >= MAX_CHOSEN {
            chosen.clear();
        }
        chosen.insert((site.to_string(), offered.to_string()), version);
    }

    /// The version `site` chose the last time a mirrored hello offered it `offered`.
    pub fn chosen(&self, site: &str, offered: &str) -> Option<crate::upstream::HttpVersion> {
        self.current();
        self.chosen.lock().unwrap_or_else(|e| e.into_inner()).get(&(site.to_string(), offered.to_string())).copied()
    }
}

/// An upstream proxy URL taken apart.
struct Via {
    socks: bool,
    host: String,
    port: u16,
    user: Option<(String, String)>,
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%').then(|| text.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        match hex {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// An upstream proxy as a record may name it: scheme, host and port, never the user name
/// or password its URL may carry. `None` for a URL that cannot be taken apart.
pub(crate) fn via_label(url: &str) -> Option<String> {
    let via = parse_via(url).ok()?;
    let scheme = url.split_once("://")?.0.to_ascii_lowercase();
    let host = if via.host.contains(':') { format!("[{}]", via.host) } else { via.host };
    Some(format!("{scheme}://{host}:{}", via.port))
}

/// Whether `url` is an upstream proxy this proxy can use for everything it does.
pub(crate) fn check_upstream_proxy(url: &str) -> io::Result<()> {
    parse_via(url).map(|_| ()).map_err(|e| {
        other(format!("upstream proxy {url:?} cannot be used ({e}): give it as http://[user:pass@]host:port or socks5://[user:pass@]host:port"))
    })
}

fn parse_via(url: &str) -> io::Result<Via> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| other("it has no scheme"))?;
    let socks = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "socks5" | "socks5h" => true,
        scheme => {
            return Err(other(format!(
                "scheme {scheme:?}: the proxy's own connections (ALPN probe, tunnels, upgrades) can only go through http:// and socks5:// proxies"
            )));
        }
    };
    let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (user, authority) = match rest.rsplit_once('@') {
        Some((user, authority)) => {
            let (name, password) = user.split_once(':').unwrap_or((user, ""));
            (Some((percent_decode(name), percent_decode(password))), authority)
        }
        None => (None, rest),
    };
    let (host, port) = match listener::split_host_port(authority) {
        Some(parts) => parts,
        None if !authority.is_empty() && !authority.contains(':') => (authority.to_string(), if socks { 1080 } else { 80 }),
        None => return Err(other("it has no usable host")),
    };
    Ok(Via { socks, host, port, user })
}

/// A TCP connection to `host:port`: direct, or through the upstream proxy `via` when one is
/// configured (`CONNECT` for an http proxy, SOCKS5 with the name left to the proxy to
/// resolve otherwise).
///
/// Directly, the name is resolved by `resolver`: the `dns` rules, then the system
/// ([`crate::spoof`]). Without `allow_local` a target on a loopback, link-local or
/// unspecified address is refused: judged after resolution (a spoofed one too), and by all
/// the addresses a name has (a name that answers with a public and a local address is
/// refused, not tried). Through an upstream proxy the name is resolved there (and the `dns`
/// rules are not applied); then only what can be told from the text is refused.
pub(crate) async fn dial(resolver: &crate::spoof::Resolver, host: &str, port: u16, via: Option<&str>, allow_local: bool) -> io::Result<TcpStream> {
    let refused = || other(local_target_refusal(&format!("{host}:{port}")));
    let Some(via) = via else {
        let addrs: Vec<std::net::SocketAddr> = resolver.lookup(host, port).await?.addrs;
        if !allow_local && addrs.iter().any(|addr| is_local_target(addr.ip())) {
            return Err(refused());
        }
        let tcp = TcpStream::connect(&addrs[..]).await?;
        let _ = tcp.set_nodelay(true);
        return Ok(tcp);
    };
    if !allow_local && (is_localhost_name(host) || host.parse::<IpAddr>().is_ok_and(is_local_target)) {
        return Err(refused());
    }
    let via = parse_via(via)?;
    let mut tcp = TcpStream::connect((via.host.as_str(), via.port))
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("upstream proxy {}:{}: {e}", via.host, via.port)))?;
    let _ = tcp.set_nodelay(true);
    if via.socks {
        socks5_connect(&mut tcp, host, port, via.user.as_ref()).await?;
    } else {
        http_connect(&mut tcp, host, port, via.user.as_ref()).await?;
    }
    Ok(tcp)
}

async fn http_connect(tcp: &mut TcpStream, host: &str, port: u16, user: Option<&(String, String)>) -> io::Result<()> {
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((name, password)) = user {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{name}:{password}"));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    tcp.write_all(request.as_bytes()).await?;
    // Byte by byte: what follows the head belongs to the tunnel.
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err(other("upstream proxy: the answer to CONNECT has no end"));
        }
        head.push(tcp.read_u8().await.map_err(|e| other(format!("upstream proxy closed during CONNECT: {e}")))?);
    }
    let line = String::from_utf8_lossy(head.split(|b| *b == b'\r').next().unwrap_or_default()).into_owned();
    let status = line.split(' ').nth(1).and_then(|code| code.parse::<u16>().ok());
    if !status.is_some_and(|code| (200..300).contains(&code)) {
        return Err(other(format!("upstream proxy refused CONNECT {target}: {line}")));
    }
    Ok(())
}

async fn socks5_connect(tcp: &mut TcpStream, host: &str, port: u16, user: Option<&(String, String)>) -> io::Result<()> {
    tcp.write_all(if user.is_some() { &[5, 2, 0, 2][..] } else { &[5, 1, 0][..] }).await?;
    let mut choice = [0u8; 2];
    tcp.read_exact(&mut choice).await?;
    match (choice[0], choice[1], user) {
        (5, 0, _) => {}
        (5, 2, Some((name, password))) => {
            if name.len() > 255 || password.len() > 255 {
                return Err(other("upstream SOCKS5 proxy: user name or password longer than 255 bytes"));
            }
            let mut auth = vec![1, name.len() as u8];
            auth.extend_from_slice(name.as_bytes());
            auth.push(password.len() as u8);
            auth.extend_from_slice(password.as_bytes());
            tcp.write_all(&auth).await?;
            let mut answer = [0u8; 2];
            tcp.read_exact(&mut answer).await?;
            if answer[1] != 0 {
                return Err(other("upstream SOCKS5 proxy refused the user name and password"));
            }
        }
        _ => return Err(other("upstream SOCKS5 proxy accepts none of the offered authentication methods")),
    }
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let len = u8::try_from(host.len()).map_err(|_| other("host name longer than 255 bytes"))?;
            request.push(3);
            request.push(len);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&request).await?;
    let mut reply = [0u8; 4];
    tcp.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(other(format!("upstream SOCKS5 proxy could not connect to {host}:{port} (reply code {})", reply[1])));
    }
    let bound = match reply[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(tcp.read_u8().await?),
        kind => return Err(other(format!("upstream SOCKS5 proxy: unknown address type {kind}"))),
    };
    let mut skip = vec![0u8; bound + 2];
    tcp.read_exact(&mut skip).await?;
    Ok(())
}

/// Accepts any certificate. Only for the probe, which sends nothing and reads nothing.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn server_name(host: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(host.to_string()).map_err(|_| other(format!("{host:?} is neither a DNS name nor an IP address")))
}

fn tls_error(e: rustls::Error) -> io::Error {
    other(format!("tls: {e}"))
}

/// Asks the site which HTTP versions it speaks: one TLS handshake offering `h2` and
/// `http/1.1`, the certificate not verified, closed without a request. Through the
/// upstream proxy `via` when one is configured.
///
/// The site names one protocol. `h2` is taken to mean it speaks HTTP/1.1 as well (a client
/// that does not offer `h2` is then served over HTTP/1.1 and the site is asked in HTTP/1.1;
/// should it refuse, that is a recorded error). Anything else, or no ALPN at all, means
/// HTTP/1.1 only.
///
/// This ClientHello is rustls', not a browser's: the site sees it once per host and run.
///
/// `at` is where to connect (`host`, or an address the client chose for it); `host` is the
/// name in the handshake either way.
pub(crate) async fn probe_alpn(resolver: &crate::spoof::Resolver, host: &str, at: &str, port: u16, via: Option<&str>, allow_local: bool) -> io::Result<Vec<String>> {
    let tcp = dial(resolver, at, port, via, allow_local).await?;
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider())))
        .with_no_client_auth();
    config.alpn_protocols = vec![H2.as_bytes().to_vec(), HTTP11.as_bytes().to_vec()];
    let mut tls = TlsConnector::from(Arc::new(config)).connect(server_name(host)?, tcp).await?;
    let speaks_h2 = tls.get_ref().1.alpn_protocol() == Some(H2.as_bytes());
    let _ = tls.shutdown().await;
    Ok(if speaks_h2 { vec![H2.to_string(), HTTP11.to_string()] } else { vec![HTTP11.to_string()] })
}

/// Records a tunnel when it ends, however it ends: also when the proxy is stopped.
struct TunnelGuard {
    session: Arc<Session>,
    /// Whether recording was on when the tunnel began: one that began while it was off is
    /// not recorded when it ends.
    recorded: bool,
    via: Option<String>,
    conn: Option<u64>,
    client: String,
    host: String,
    reason: String,
    up: AtomicU64,
    down: AtomicU64,
    start: Instant,
}

impl TunnelGuard {
    fn new(ctx: &ConnCtx, host: &str, port: u16, reason: &str) -> TunnelGuard {
        let host = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        TunnelGuard {
            session: ctx.shared.session.clone(),
            recorded: ctx.shared.session.recording(),
            via: ctx.shared.upstream_proxy.as_deref().and_then(via_label),
            conn: ctx.conn.as_ref().and_then(|conn| conn.number()),
            client: ctx.client.clone(),
            host,
            reason: reason.to_string(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            start: Instant::now(),
        }
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        if !self.recorded {
            return;
        }
        let _ = self.session.tunnel(TunnelRecord {
            client: std::mem::take(&mut self.client),
            host: std::mem::take(&mut self.host),
            reason: std::mem::take(&mut self.reason),
            via: self.via.take(),
            conn: self.conn,
            up_bytes: self.up.load(Ordering::Relaxed),
            down_bytes: self.down.load(Ordering::Relaxed),
            ms: u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
    }
}

/// Copies until `from` ends, counting, then closes `to` for writing. `passed` is shown what
/// was forwarded, after it was: it sees the bytes and has no say in them. With `shaped`
/// (the throttle, whether this is the way down, and when the first byte may go at the
/// earliest) it goes no faster than the throttle lets it.
async fn copy_counting<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    from: &mut R,
    to: &mut W,
    count: &AtomicU64,
    passed: impl Fn(&[u8]),
    shaped: Option<(&crate::throttle::Shaper, bool, Option<tokio::time::Instant>)>,
) -> io::Result<()> {
    if let Some((shaper, down, hold_until)) = shaped {
        return shaper
            .copy(down, from, to, hold_until, |bytes| {
                count.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                passed(bytes);
            })
            .await;
    }
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            let _ = to.shutdown().await;
            return Ok(());
        }
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
        count.fetch_add(n as u64, Ordering::Relaxed);
        passed(&buf[..n]);
    }
}

/// Joins two connections until both directions have ended, or one has failed. With
/// `frames`, what passed is read as WebSocket and recorded. With `shaper`, each direction
/// goes as fast as the throttle lets it, and the first byte from the site not before
/// `hold_until`.
async fn copy_both<A: Io, B: Io>(
    client: A,
    site: B,
    up: &AtomicU64,
    down: &AtomicU64,
    frames: Option<&crate::ws::Recorder>,
    shaper: Option<&crate::throttle::Shaper>,
    hold_until: Option<tokio::time::Instant>,
) {
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut site_r, mut site_w) = tokio::io::split(site);
    let show = |from_client: bool| {
        move |bytes: &[u8]| {
            if let Some(frames) = frames {
                frames.passed(from_client, bytes);
            }
        }
    };
    let upward = copy_counting(&mut client_r, &mut site_w, up, show(true), shaper.map(|shaper| (shaper, false, None)));
    let downward = copy_counting(&mut site_r, &mut client_w, down, show(false), shaper.map(|shaper| (shaper, true, hold_until)));
    tokio::pin!(upward, downward);
    let (mut up_done, mut down_done) = (false, false);
    while !(up_done && down_done) {
        tokio::select! {
            result = &mut upward, if !up_done => {
                if result.is_err() { return }
                up_done = true;
            }
            result = &mut downward, if !down_done => {
                if result.is_err() { return }
                down_done = true;
            }
        }
    }
}

/// What is known of a tunnel that is not read, beside the host and port it was asked for.
#[derive(Clone, Copy, Default)]
struct Carried<'a> {
    /// The site the ClientHello names, where the tunnel was asked for by address.
    site: Option<&'a str>,
    /// `https` for TLS, `http` for what began like an HTTP/1 request; else not known.
    scheme: Option<&'a str>,
}

const TLS: Carried<'static> = Carried { site: None, scheme: Some("https") };

/// Passes a connection through to the site unread, and records it as one tunnel line.
/// `dialed` is the site's connection when it was made already (while the client was
/// silent, [`first_bytes`]): then it is the one used.
///
/// The rules have one say here ([`crate::rules::Active::on_tunnel`]): a block rule that
/// names the host and asks for nothing a tunnel hides refuses it. Then no connection is
/// made to the site and the client's is closed; the tunnel line says which rule. Any other
/// rule that names the host is named on the line as not applied.
async fn tunnel<IO: Io>(io: IO, host: &str, port: u16, reason: &str, carried: Carried<'_>, ctx: &ConnCtx, dialed: Option<TcpStream>) {
    let mut guard = TunnelGuard::new(ctx, host, port, reason);
    let shared = &ctx.shared;
    let rules = shared.rules();
    let mut reason = reason.to_string();
    if !rules.is_empty() {
        let names: Vec<&str> = [Some(host), carried.site.filter(|site| *site != host)].into_iter().flatten().collect();
        let verdict = rules.on_tunnel(&names, port, carried.scheme);
        if let Some(id) = verdict.blocked {
            guard.reason = format!("{reason}; blocked by rule {id}: the tunnel was not opened, nothing was sent to the site");
            return;
        }
        if !verdict.unapplied.is_empty() {
            reason = format!(
                "{reason}; not applied: {} (rules that name this host; a tunnel that is not read shows no requests to apply them to)",
                verdict.unapplied.join(", ")
            );
            guard.reason = reason.clone();
        }
    }
    // The throttle, when one slows this tunnel: by its host, as a rule judges a tunnel.
    let names: Vec<&str> = [Some(host), carried.site.filter(|site| *site != host)].into_iter().flatten().collect();
    let shaper = ctx.tunnel_shaper(&rules, &names, port, carried.scheme);
    if let Some(shaper) = &shaper {
        reason = format!("{reason}; {}", shaper.note);
        guard.reason = reason.clone();
    }
    // The site's first byte waits for the throttle's latency, counted from now.
    let hold_until = shaper.as_ref().filter(|shaper| !shaper.latency.is_zero()).map(|shaper| tokio::time::Instant::now() + shaper.latency);
    if let Some(site) = dialed {
        return copy_both(io, site, &guard.up, &guard.down, None, shaper.as_ref(), hold_until).await;
    }
    // The `dns` rule that resolves the host, when one does: said on the tunnel's line.
    if let Some(said) = spoof_said(shared, host) {
        reason = format!("{reason}; {said}");
        guard.reason = reason.clone();
    }
    let reason = reason.as_str();
    match tokio::time::timeout(shared.connect_timeout, dial(shared.upstream.resolver(), host, port, shared.upstream_proxy.as_deref(), ctx.local_ok_at(host, port))).await {
        Ok(Ok(site)) => copy_both(io, site, &guard.up, &guard.down, None, shaper.as_ref(), hold_until).await,
        Ok(Err(e)) => guard.reason = format!("{reason}; connect failed: {e}"),
        Err(_) => guard.reason = format!("{reason}; connect timed out"),
    }
}

/// What a tunnel's line says of the `dns` rule that resolves `host`, when one does: that it
/// did, or (through an upstream proxy, which resolves names itself) that it was not applied.
fn spoof_said(shared: &listener::Shared, host: &str) -> Option<String> {
    let spoof = shared.upstream.resolver().spoof(host)?;
    Some(match shared.upstream_proxy {
        Some(_) => format!("{}: not applied: the tunnel went through the upstream proxy, which resolves {host} itself", spoof.id),
        None => spoof.note(host),
    })
}

#[derive(Clone, Copy)]
enum First {
    Tls,
    Http,
    Other,
}

/// How a connection began ([`first_bytes`]).
enum Begun {
    /// The client spoke first: what its first bytes are, and the site's connection when it
    /// was dialled while the client was silent (the site has said nothing on it).
    Client(First, Option<TcpStream>),
    /// The client closed before it said anything.
    Closed,
    /// The site spoke first (or closed), on the connection dialled while the client was
    /// silent: a protocol in which the server greets the client.
    Site(TcpStream),
}

/// Reads a client's first bytes into `first` until what they are can be told, for at most
/// [`CLIENT_PATIENCE`]. With `early` (a redirected connection: the site it was on its way
/// to), the site is dialled once the client has been silent for [`SERVER_FIRST_WAIT`], and
/// whichever speaks first decides: the site, when its bytes (or its close) come before the
/// client's.
async fn first_bytes<IO: Io>(io: &mut IO, first: &mut BytesMut, early: Option<(&str, u16, &ConnCtx)>) -> Begun {
    let deadline = tokio::time::Instant::now() + CLIENT_PATIENCE;
    let wait = tokio::time::sleep(SERVER_FIRST_WAIT);
    tokio::pin!(wait);
    let mut waiting = early.is_some();
    let mut dialing: Option<Pin<Box<dyn std::future::Future<Output = Option<TcpStream>> + Send + '_>>> = None;
    let mut site: Option<TcpStream> = None;
    loop {
        if let Some(kind) = classify(first) {
            return Begun::Client(kind, site);
        }
        tokio::select! {
            read = io.read_buf(first) => match read {
                Ok(0) if first.is_empty() => return Begun::Closed,
                Ok(n) if n > 0 => {}
                // Cut off: not ours to read.
                _ => return Begun::Client(First::Other, site),
            },
            // Silent: not ours to read either. With a site that was dialled and said nothing.
            () = tokio::time::sleep_until(deadline) => return Begun::Client(First::Other, site),
            () = &mut wait, if waiting => {
                waiting = false;
                if let Some((host, port, ctx)) = early {
                    let shared = &ctx.shared;
                    // A site that cannot be reached now is no site that speaks first: the
                    // client is waited for as before, and what serves it says why.
                    dialing = Some(Box::pin(async move {
                        tokio::time::timeout(shared.connect_timeout, dial(shared.upstream.resolver(), host, port, shared.upstream_proxy.as_deref(), ctx.local_ok_at(host, port))).await.ok()?.ok()
                    }));
                }
            }
            dialed = async { dialing.as_mut().expect("guarded").await }, if dialing.is_some() => {
                dialing = None;
                site = dialed;
            }
            _ = async { site.as_ref().expect("guarded").peek(&mut [0u8; 1]).await }, if site.is_some() => {
                return Begun::Site(site.take().expect("guarded"));
            }
        }
    }
}

/// What the first bytes of a connection are, or `None` while that cannot be told yet.
fn classify(first: &[u8]) -> Option<First> {
    match first {
        [] => None,
        [0x16, ..] => Some(First::Tls),
        _ => {
            // A request line starts with a method: capital letters, then a space.
            let letters = first.iter().take_while(|b| b.is_ascii_uppercase()).count();
            match first.get(letters) {
                Some(b' ') if letters >= 3 => Some(First::Http),
                None if letters < 16 => None,
                _ => Some(First::Other),
            }
        }
    }
}

/// How the reading of a client's ClientHello ended.
enum HelloRead {
    Whole(Box<geist_fingerprint::ClientHello>),
    /// Not a ClientHello this proxy can take apart.
    Invalid,
    /// The connection ended, or failed, before the hello was whole.
    Closed,
    /// Not whole after [`CLIENT_PATIENCE`].
    Stalled,
    /// Not whole after [`MAX_HELLO`] bytes, or cut into more records than is looked at.
    TooLong,
}

/// The fewest bytes a client's first flight must have before its ClientHello can be whole:
/// a record header, the handshake header and the length that one names. `0` while that
/// cannot be told (the handshake header is in the first record when that carries four
/// bytes or more, as every client's does; where not, every read is a try).
fn hello_needs(first: &[u8]) -> usize {
    match first {
        [_, _, _, hi, lo, _, a, b, c, ..] if u16::from_be_bytes([*hi, *lo]) >= 4 => 9 + u32::from_be_bytes([0, *a, *b, *c]) as usize,
        _ => 0,
    }
}

/// Reads on until the ClientHello that `first` begins is whole: it may come in several
/// TCP segments and in several TLS records, and be longer than one record can carry.
/// Nothing is taken from the client that is not kept in `first`, which whoever serves the
/// connection next is given to read again from its first byte.
///
/// Bounded three ways: by `patience` for all of it, by [`MAX_HELLO`] bytes, and by
/// [`MAX_HELLO_TRIES`] looks at a hello that should be whole.
async fn read_hello<IO: Io>(io: &mut IO, first: &mut BytesMut, patience: Duration) -> HelloRead {
    let deadline = tokio::time::Instant::now() + patience;
    let mut tries = 0;
    // One look before the length the bytes give themselves has come, as soon as the first
    // record's header and the handshake header are there: what is no ClientHello (another
    // protocol that begins with 0x16) is known as that at once, not after `patience`.
    let mut looked_early = false;
    loop {
        let whole = first.len() >= hello_needs(first);
        if whole || (!looked_early && first.len() >= 9) {
            if whole {
                tries += 1;
            } else {
                looked_early = true;
            }
            match geist_fingerprint::client_hello(first) {
                geist_fingerprint::Hello::Complete(hello) => return HelloRead::Whole(Box::new(hello)),
                geist_fingerprint::Hello::Invalid(_) => return HelloRead::Invalid,
                geist_fingerprint::Hello::Incomplete => {}
            }
        }
        if first.len() >= MAX_HELLO || tries >= MAX_HELLO_TRIES {
            return HelloRead::TooLong;
        }
        match tokio::time::timeout_at(deadline, io.read_buf(first)).await {
            Ok(Ok(n)) if n > 0 => {}
            Ok(_) => return HelloRead::Closed,
            Err(_) => return HelloRead::Stalled,
        }
    }
}

/// A handshake with the client that did not come about: one `tunnel` line in the index
/// that says so, and the same in the connection's record.
fn handshake_failed(ctx: &ConnCtx, host: &str, port: u16, why: &str) {
    if let Some(conn) = &ctx.conn {
        conn.handshake_failed(why);
    }
    drop(TunnelGuard::new(ctx, host, port, &format!("tls handshake failed: {why}")));
}

/// Decides what a tunnel to `host:port` carries by its first bytes, without consuming
/// them, and serves it: TLS to an intercepted host is terminated, plain HTTP/1 is read,
/// everything else is passed through unread. Used after `CONNECT` (`via` is `connect`),
/// after SOCKS5 (`socks5`) and for a WireGuard peer's connection (`wireguard`).
///
/// A redirected connection (a WireGuard peer's, or one asked of the SOCKS port by address:
/// the client may not know there is a proxy) whose client is silent for
/// [`SERVER_FIRST_WAIT`] has its site dialled; when the site then speaks before the client,
/// the connection is passed through unread and its tunnel line says `server spoke first`.
/// [`CLIENT_PATIENCE`] stays the bound on the client's silence.
///
/// The connection's record begins here. A ClientHello is read to its end and recorded
/// before anything is decided, also for a tunnel that is then not read.
pub(crate) async fn after_connect<IO: Io>(mut io: IO, host: &str, port: u16, via: &str, ctx: &ConnCtx) {
    let shared = &ctx.shared;
    // The name a WireGuard peer asked the proxy's DNS for and was told this address for:
    // the site, when nothing on the connection itself names one.
    let asked = ctx.asked.as_deref().filter(|_| host.parse::<IpAddr>().is_ok());
    let redirected = via == "wireguard" || (via == "socks5" && host.parse::<IpAddr>().is_ok());
    // Not dialled early: a site that a block rule would refuse the tunnel to.
    let blocked = || {
        let rules = shared.rules();
        let names: Vec<&str> = [Some(host), asked].into_iter().flatten().collect();
        !rules.is_empty() && rules.on_tunnel(&names, port, None).blocked.is_some()
    };
    let early = (redirected && !blocked()).then_some((host, port, ctx));
    let mut first = BytesMut::with_capacity(64);
    let begun = first_bytes(&mut io, &mut first, early).await;
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let (kind, mut dialed) = match begun {
        // Closed before it said anything: there is nothing to serve or to record.
        Begun::Closed => return,
        Begun::Client(kind, dialed) => (kind, dialed),
        Begun::Site(site) => {
            let conn = ctx.begin_record(&target, via);
            let _closing = conn.closing();
            let ctx = &ConnCtx { conn: Some(conn.clone()), ..ctx.clone() };
            let io = Rewind::new(io, first.freeze());
            return tunnel(io, host, port, "server spoke first", Carried { site: asked, scheme: None }, ctx, Some(site)).await;
        }
    };
    let conn = ctx.begin_record(&target, via);
    let _closing = conn.closing();
    let ctx = &ConnCtx { conn: Some(conn.clone()), ..ctx.clone() };

    let hello = match kind {
        First::Tls => Some(read_hello(&mut io, &mut first, CLIENT_PATIENCE).await),
        _ => None,
    };
    let io = Rewind::new(io, first.freeze());
    // The proxy's own page is read whatever the lists say: it is not a site.
    let own = port == 80 && host.eq_ignore_ascii_case(crate::caserve::MAGIC_HOST);
    let read = own || intercepts(host, &shared.passthrough, &shared.focus);
    // A client that was told an IP address (SOCKS5 without remote DNS, `curl --resolve`)
    // names the site only in its ClientHello: whether such a tunnel is read is decided by
    // that name as well, unless the address itself is on the passthrough list.
    let named_later = host.parse::<IpAddr>().is_ok() && intercepts(host, &shared.passthrough, &[]);
    // A site that was dialled early and is not passed through is let go of before the
    // connection is served otherwise: closed without a byte having been sent on it.
    let mut unneeded = || drop(dialed.take());
    match (kind, hello) {
        (_, Some(HelloRead::Whole(hello))) => {
            conn.client_hello(&hello);
            let sni = hello.sni();
            let site = site_of(host, sni.as_deref(), asked);
            // Decided here, by the hello as this proxy read it: a client whose hello the
            // TLS library would refuse (an app with a TLS stack of its own) is still
            // passed through when its site is on the list.
            if intercepts_any(&[host, site], &shared.passthrough, &shared.focus) {
                unneeded();
                terminate(io, host, port, ctx).await
            } else {
                tunnel(io, host, port, "passthrough", Carried { site: Some(site), ..TLS }, ctx, dialed.take()).await
            }
        }
        // A hello that never became whole. Nothing was written to the client yet: a tunnel
        // that would not be read by its address is passed on with what the client did say.
        (_, Some(HelloRead::Stalled | HelloRead::TooLong)) if !read => tunnel(io, host, port, "passthrough", Carried { site: asked, ..TLS }, ctx, dialed.take()).await,
        (_, Some(HelloRead::Stalled)) => {
            unneeded();
            handshake_failed(ctx, host, port, "the client did not finish its ClientHello")
        }
        (_, Some(HelloRead::TooLong)) => {
            unneeded();
            handshake_failed(
                ctx,
                host,
                port,
                &format!("the ClientHello was not whole after {} KiB, or came in more than {MAX_HELLO_TRIES} records", MAX_HELLO / 1024),
            )
        }
        // Something this proxy cannot take apart, or cut off: the TLS library says what is
        // wrong with it, when the tunnel is one to read.
        (_, Some(HelloRead::Invalid | HelloRead::Closed)) if read || named_later => {
            unneeded();
            terminate(io, host, port, ctx).await
        }
        _ if !read => {
            let scheme = match kind {
                First::Tls => Some("https"),
                First::Http => Some("http"),
                First::Other => None,
            };
            tunnel(io, host, port, "passthrough", Carried { site: asked, scheme }, ctx, dialed.take()).await
        }
        (First::Http, _) => {
            unneeded();
            conn.intercepted(true);
            // Requests are for the name the device asked for, at the address it chose.
            let site = asked.unwrap_or(host);
            let authority = authority_for("http", site, port);
            let ctx = &ConnCtx { chosen: chosen_address(host, site, port), ..ctx.clone() };
            serve_http1(io, "http", Some(&authority), ctx).await;
        }
        _ => tunnel(io, host, port, "not tls", Carried { site: asked, scheme: None }, ctx, dialed.take()).await,
    }
}

/// TLS that came to the proxy port without `CONNECT`: the browser the proxy launched
/// ([`crate::browser`]), whose resolver rule sends every host to that port. Where it is
/// going is the name its ClientHello gives (SNI), port 443 — the port the URL had is in each
/// request's `:authority` or `Host`, which is where its requests go ([`ConnCtx::transparent`];
/// the upstream connection is made for the first request, not before). From there it is
/// served as a tunnel to that name would be ([`after_connect`], `via` `browser`): read when
/// the name is intercepted, passed through to `name:443` when it is not.
///
/// A hello without a name cannot be told where it goes (Chrome sends none for an address):
/// it is recorded as a handshake that failed, and closed.
pub(crate) async fn transparent<IO: Io>(mut io: IO, ctx: &ConnCtx) {
    let mut first = BytesMut::with_capacity(2048);
    let read = read_hello(&mut io, &mut first, CLIENT_PATIENCE).await;
    let ctx = &ConnCtx { transparent: true, ..ctx.clone() };
    let sni = match &read {
        HelloRead::Whole(hello) => hello.sni(),
        HelloRead::Closed => return,
        _ => None,
    };
    match sni {
        Some(sni) => after_connect(Rewind::new(io, first.freeze()), &sni, 443, "browser", ctx).await,
        None => {
            let conn = ctx.begin_record("", "browser");
            let _closing = conn.closing();
            if let HelloRead::Whole(hello) = &read {
                conn.client_hello(hello);
            }
            let ctx = &ConnCtx { conn: Some(conn), ..ctx.clone() };
            let why = match read {
                HelloRead::Whole(_) => "the ClientHello names no server (SNI): TLS that comes without CONNECT is told where it goes by that name alone",
                _ => "the client did not send a ClientHello that could be read to its end",
            };
            handshake_failed(ctx, "(no name)", 443, why);
        }
    }
}

/// Which site a connection to `host` is for. A name is the site. An address is not: then
/// the site is the name the ClientHello gives (`sni`) — a client that was told an IP
/// address (SOCKS5 without remote DNS, `curl --resolve`, a device in the WireGuard tunnel)
/// still names the site there — and without one the name the device asked the proxy's DNS
/// for (`asked`), and without that the address.
pub(crate) fn site_of<'a>(host: &'a str, sni: Option<&'a str>, asked: Option<&'a str>) -> &'a str {
    if host.parse::<IpAddr>().is_err() {
        return host;
    }
    sni.or(asked).unwrap_or(host)
}

/// Where requests for `site` go when the client chose the address itself: `host`, when it
/// is an address and the site has a name.
pub(crate) fn chosen_address(host: &str, site: &str, port: u16) -> Option<Arc<(String, std::net::SocketAddr)>> {
    match host.parse::<IpAddr>() {
        Ok(ip) if site != host => Some(Arc::new((site.to_string(), std::net::SocketAddr::new(ip, port)))),
        _ => None,
    }
}

/// Answers every handshake with the one certificate it was made with.
#[derive(Debug)]
pub(crate) struct OneCertificate(pub Arc<CertifiedKey>);

impl ResolvesServerCert for OneCertificate {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Which HTTP versions `site` (at `at`, port `port`) speaks, as far as can be known before a
/// client's handshake is answered: what it chose when a mirrored client's hello offered it
/// the same list (`offered`), else what the ALPN probe finds; and, when the probe failed,
/// the note every exchange of the connection gets.
async fn site_speaks(ctx: &ConnCtx, site: &str, at: &str, port: u16, offered: Option<&str>) -> (Option<Vec<String>>, Option<String>) {
    let shared = &ctx.shared;
    // What this site chose when a mirrored client's hello offered it the same list is what
    // it will choose for this client's: that is known better than by any probe, and without
    // one. (Nothing is known this way before the first mirrored request to the site.)
    let chose = offered.and_then(|offered| shared.alpn.chosen(&AlpnCache::site(site, at, port), offered));
    match (chose, shared.probe) {
        (Some(crate::upstream::HttpVersion::H2), _) => (Some(vec![H2.to_string(), HTTP11.to_string()]), None),
        (Some(crate::upstream::HttpVersion::H1), _) => (Some(vec![HTTP11.to_string()]), None),
        (None, Probe::Rustls) => match shared.alpn.get(shared.upstream.resolver(), site, at, port, shared.upstream_proxy.as_deref(), ctx.local_ok_at(site, port), shared.connect_timeout).await {
            Ok(speaks) => (Some(speaks), None),
            // Every exchange on this connection is told: what the client was offered was
            // a guess.
            Err(e) => (
                None,
                Some(format!(
                    "the ALPN probe of {site}:{port} failed ({e}): the client was offered both h2 and http/1.1 without it being \
                     known which the site speaks"
                )),
            ),
        },
        (None, Probe::Off) => (None, None),
        // Not a choice a site makes over TCP: never learnt here.
        (Some(crate::upstream::HttpVersion::H3), _) => (None, None),
    }
}

/// The ALPN list the proxy answers a client with: what the site speaks (or, unknown,
/// everything served here). rustls picks the first the client offered too and refuses the
/// handshake when there is none. A client that offered nothing is offered nothing.
fn alpn_offered(offered: bool, site_speaks: Option<Vec<String>>) -> Vec<Vec<u8>> {
    let ours = [H2, HTTP11];
    if !offered {
        return Vec::new();
    }
    let site_speaks = site_speaks.unwrap_or_else(|| ours.iter().map(|p| p.to_string()).collect());
    ours.iter().filter(|p| site_speaks.iter().any(|s| s == *p)).map(|p| p.as_bytes().to_vec()).collect()
}

/// A connection that is refused before anything is served on it: one `tunnel` line, with
/// `reason`, and nothing else.
pub(crate) fn refused(ctx: &ConnCtx, host: &str, port: u16, reason: &str) {
    drop(TunnelGuard::new(ctx, host, port, reason));
}

/// A port forward's connection, passed through to `host:port` unread: as every tunnel that is
/// not read, with `reason` on its line.
pub(crate) async fn forward<IO: Io>(io: IO, host: &str, port: u16, reason: &str, ctx: &ConnCtx) {
    tunnel(io, host, port, reason, Carried::default(), ctx, None).await;
}

/// TLS that came to a reverse proxy ([`crate::reverse`]): its ClientHello is read and
/// recorded, the handshake answered with a leaf for the target's name (or the name given,
/// good for the listener's address as well) and the HTTP versions the target speaks
/// (`http/1.1` alone for an `http://` target), and what is inside served as requests for the
/// target.
pub(crate) async fn reverse_tls<IO: Io>(mut io: IO, ctx: &ConnCtx) {
    let Some(listening) = ctx.reverse.clone() else { return };
    let shared = &ctx.shared;
    let target = &listening.spec.target;
    let (host, port) = (target.host.as_str(), target.port);
    let mut first = BytesMut::with_capacity(2048);
    let read = read_hello(&mut io, &mut first, CLIENT_PATIENCE).await;
    // Gone before its hello was whole: nothing to serve, or to record.
    if matches!(read, HelloRead::Closed) {
        return;
    }
    let conn = ctx.begin_record(&target.authority(), "reverse");
    let _closing = conn.closing();
    if let HelloRead::Whole(hello) = &read {
        conn.client_hello(hello);
    }
    let ctx = &ConnCtx { conn: Some(conn.clone()), ..ctx.clone() };
    match read {
        HelloRead::Stalled => return handshake_failed(ctx, host, port, "the client did not finish its ClientHello"),
        HelloRead::TooLong => {
            return handshake_failed(ctx, host, port, &format!("the ClientHello was not whole after {} KiB, or came in more than {MAX_HELLO_TRIES} records", MAX_HELLO / 1024));
        }
        // What the TLS library makes of one it cannot take apart, it says below.
        HelloRead::Whole(_) | HelloRead::Invalid | HelloRead::Closed => {}
    }
    let wrote = Arc::new(Mutex::new(Vec::new()));
    let failed = |e: Option<&io::Error>, why: String| {
        conn.server_flight(&wrote.lock().unwrap_or_else(|e| e.into_inner()));
        if let Some(rustls::Error::AlertReceived(alert)) = e.and_then(|e| e.get_ref()).and_then(|e| e.downcast_ref::<rustls::Error>()) {
            conn.alert("in", &format!("{alert:?}"));
        }
        handshake_failed(ctx, host, port, &why)
    };
    let recording = Recording { io: Rewind::new(io, first.freeze()), seen: None, wrote: Some(wrote.clone()) };
    let start = match tokio::time::timeout(CLIENT_PATIENCE, LazyConfigAcceptor::new(rustls::server::Acceptor::default(), recording)).await {
        Ok(Ok(start)) => start,
        Ok(Err(e)) => return failed(Some(&e), e.to_string()),
        Err(_) => return failed(None, "the client did not finish its ClientHello".to_string()),
    };
    let offered = start.client_hello().alpn().map(|protocols| protocols.map(|p| String::from_utf8_lossy(p).into_owned()).collect::<Vec<_>>().join(","));
    // Without TLS to the target there is no ALPN to agree on HTTP/2 by: HTTP/1.1 alone.
    let (site_speaks, probe_failed) = match target.scheme.as_str() {
        "https" => site_speaks(ctx, host, host, port, offered.as_deref()).await,
        _ => (Some(vec![HTTP11.to_string()]), None),
    };
    let alpn = alpn_offered(offered.is_some(), site_speaks);
    let name = listening.spec.leaf_name();
    let leaf = match listening.addr.ip() {
        ip if ip.is_unspecified() => shared.ca.leaf(name),
        ip => shared.ca.leaf_at(name, ip),
    };
    let mut config = match ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions() {
        Ok(builder) => builder.with_no_client_auth().with_cert_resolver(Arc::new(OneCertificate(leaf.clone()))),
        Err(e) => return failed(None, e.to_string()),
    };
    config.alpn_protocols = alpn;
    // As for every client: no tickets, so every connection's hello is a first visit's.
    config.send_tls13_tickets = 0;
    let mut tls = match tokio::time::timeout(CLIENT_PATIENCE, start.into_stream(Arc::new(config))).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => return failed(Some(&e), e.to_string()),
        Err(_) => return failed(None, "the client did not finish the handshake".to_string()),
    };
    tls.get_mut().0.wrote = None;
    conn.server_flight(&wrote.lock().unwrap_or_else(|e| e.into_inner()));
    let agreed = tls.get_ref().1.alpn_protocol().map(|protocol| String::from_utf8_lossy(protocol).into_owned());
    // An HTTP/1 client's identity is decided now; an HTTP/2 client's at its first request.
    let identity = match agreed.as_deref() {
        Some(H2) => None,
        _ => Some(listener::identify(ctx, &conn, None, None, host).await),
    };
    let chain: Vec<&[u8]> = leaf.cert.iter().map(|der| der.as_ref()).collect();
    conn.handshake_done_chain(agreed.as_deref(), &chain, None);
    let authority = target.authority();
    let ctx = &ConnCtx { notes: Arc::new(probe_failed.into_iter().collect()), identity, ..ctx.clone() };
    if agreed.as_deref() == Some(H2) {
        crate::h2_inbound::serve_h2(tls, &authority, ctx).await;
    } else {
        serve_http1(tls, &target.scheme, Some(&authority), ctx).await;
    }
}

/// Terminates the client's TLS with a leaf certificate for the name it asked for, offering
/// it the HTTP versions the site speaks, and serves what is inside.
async fn terminate<IO: Io>(io: IO, host: &str, port: u16, ctx: &ConnCtx) {
    let shared = &ctx.shared;
    // What the proxy writes first is kept until the handshake is over, whichever way.
    let wrote = Arc::new(Mutex::new(Vec::new()));
    let failed = |e: Option<&io::Error>, why: String| {
        if let Some(conn) = &ctx.conn {
            conn.server_flight(&wrote.lock().unwrap_or_else(|e| e.into_inner()));
            // The client said why it will not go on (it does not trust the CA, mostly).
            if let Some(rustls::Error::AlertReceived(alert)) = e.and_then(|e| e.get_ref()).and_then(|e| e.downcast_ref::<rustls::Error>()) {
                conn.alert("in", &format!("{alert:?}"));
            }
        }
        handshake_failed(ctx, host, port, &why)
    };

    let host_is_read = intercepts(host, &shared.passthrough, &shared.focus);
    let recording = Recording { io, seen: Some(BytesMut::new()), wrote: Some(wrote.clone()) };
    let mut acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), recording);
    let mut start = match tokio::time::timeout(CLIENT_PATIENCE, &mut acceptor).await {
        Ok(Ok(start)) => start,
        Ok(Err(e)) => return failed(Some(&e), e.to_string()),
        Err(_) => {
            // Nothing was written to the client yet. A tunnel that would not be read by its
            // address is still passed on, with what the client did say.
            return match acceptor.take_io() {
                Some(Recording { io, seen, .. }) if !host_is_read => {
                    tunnel(Rewind::new(io, seen.unwrap_or_default().freeze()), host, port, "passthrough", TLS, ctx, None).await
                }
                _ => failed(None, "the client did not finish its ClientHello".to_string()),
            };
        }
    };
    // What the client offers to speak, as it wrote it: the names, joined by commas.
    let (sni, offered) = {
        let hello = start.client_hello();
        let offered = hello.alpn().map(|protocols| protocols.map(|p| String::from_utf8_lossy(p).into_owned()).collect::<Vec<_>>().join(","));
        (hello.server_name().map(str::to_string), offered)
    };
    // A client that was told an IP address (SOCKS5 without remote DNS, `curl --resolve`)
    // still names the site in its hello: that name is the site. A device in the tunnel
    // whose hello names nobody is taken by the name it asked DNS for.
    let asked = ctx.asked.as_deref().filter(|_| host.parse::<IpAddr>().is_ok());
    let site = site_of(host, sni.as_deref(), asked);
    // Decided here and not before: `--passthrough` and `--focus` name sites, and only now
    // is it known which site this is. Nothing has been answered; a tunnel that is not read
    // goes to the site with the ClientHello exactly as the client sent it.
    let hello_bytes = start.io.seen.take().unwrap_or_default().freeze();
    if !intercepts_any(&[host, site], &shared.passthrough, &shared.focus) {
        return tunnel(Rewind::new(start.io.io, hello_bytes), host, port, "passthrough", Carried { site: Some(site), ..TLS }, ctx, None).await;
    }

    // The probe asks the site where the client's request will go: at the address the client
    // connected to.
    let (site_speaks, probe_failed) = site_speaks(ctx, site, host, port, offered.as_deref()).await;
    let alpn = alpn_offered(offered.is_some(), site_speaks);

    // The certificate is for the name the client gave. One that gave none checks against
    // what it connected to in its own mind — the name it asked DNS for, or the address
    // itself: such a certificate is good for both.
    let leaf = match (&sni, asked, host.parse::<IpAddr>()) {
        (None, Some(name), Ok(address)) => shared.ca.leaf_at(name, address),
        _ => shared.ca.leaf(sni.as_deref().unwrap_or(host)),
    };
    let mut config = match ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions() {
        Ok(builder) => builder.with_no_client_auth().with_cert_resolver(Arc::new(OneCertificate(leaf.clone()))),
        Err(e) => return failed(None, e.to_string()),
    };
    config.alpn_protocols = alpn;
    // No session tickets: a client that resumes says so in its hello (pre_shared_key), and
    // such a hello cannot be shown to a site in the client's name. Every connection of a
    // client therefore begins with the hello of a first visit, which can be.
    config.send_tls13_tickets = 0;
    let mut tls = match tokio::time::timeout(CLIENT_PATIENCE, start.into_stream(Arc::new(config))).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => return failed(Some(&e), e.to_string()),
        Err(_) => return failed(None, "the client did not finish the handshake".to_string()),
    };
    // The handshake is done, and with it the copying: from here on the connection carries
    // requests and responses, and those are the exchanges' to record.
    tls.get_mut().0.wrote = None;
    let mut identity = None;
    if let Some(conn) = &ctx.conn {
        conn.server_flight(&wrote.lock().unwrap_or_else(|e| e.into_inner()));
        let agreed = tls.get_ref().1.alpn_protocol().map(|protocol| String::from_utf8_lossy(protocol).into_owned());
        // An HTTP/1 client has said all there is to mirror with its hello: its identity
        // towards sites is decided now, before the record's line goes into the index.
        // (An HTTP/2 client's is decided at its first request, with what it opens with.)
        // Its requests go to the tunnel's site, unless one names another in full.
        if agreed.as_deref() != Some(H2) {
            identity = Some(listener::identify(ctx, conn, None, None, site).await);
        }
        let chain: Vec<&[u8]> = leaf.cert.iter().map(|der| der.as_ref()).collect();
        conn.handshake_done_chain(agreed.as_deref(), &chain, None);
    }

    let authority = authority_for("https", site, port);
    // The name is the site, but where that site is was the client's choice: requests for
    // it go to the address the tunnel was asked for.
    let chosen = chosen_address(host, site, port);
    let ctx = &ConnCtx { chosen, notes: Arc::new(probe_failed.into_iter().collect()), identity, ..ctx.clone() };
    if tls.get_ref().1.alpn_protocol() == Some(H2.as_bytes()) {
        crate::h2_inbound::serve_h2(tls, &authority, ctx).await;
    } else {
        serve_http1(tls, "https", Some(&authority), ctx).await;
    }
}

/// Whether a request asks to switch the connection to another protocol (WebSocket).
pub(crate) fn is_upgrade(head: &RequestHead) -> bool {
    listener::has_token(&head.headers, "connection", "upgrade") && http1::header(&head.headers, "upgrade").is_some()
}

/// Host and port of an absolute URL.
pub(crate) fn url_target(url: &str, scheme: &str) -> Option<(String, u16)> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let default = if scheme == "https" { 443 } else { 80 };
    listener::split_host_port(authority).or_else(|| {
        let host = authority.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(authority);
        (!host.is_empty()).then(|| (host.to_string(), default))
    })
}

/// The roots a site's certificate is checked against when the proxy itself connects:
/// the same as the upstream client's (the bundled web roots plus `--upstream-ca`).
fn site_tls_config(extra_roots_pem: Option<&str>) -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        // A root this build of rustls cannot use is one fewer, not a failure.
        let _ = roots.add(der.clone());
    }
    if let Some(pem) = extra_roots_pem {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = cert.map_err(|e| other(format!("upstream CA: {e}")))?;
            roots.add(cert).map_err(|e| other(format!("upstream CA: {e}")))?;
        }
    }
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![HTTP11.as_bytes().to_vec()];
    Ok(Arc::new(config))
}

/// The two request headers that are addressed to the proxy.
fn is_for_the_proxy(name: &str) -> bool {
    name.eq_ignore_ascii_case("proxy-connection") || name.eq_ignore_ascii_case("proxy-authorization")
}

/// The request head for the site: origin form, the client's header lines in their order
/// and spelling, without the two that are for the proxy.
fn upgrade_head(head: &RequestHead, url: &str) -> Vec<u8> {
    let path = match url.split_once("://").map(|(_, rest)| rest) {
        Some(rest) => rest.find(['/', '?']).map_or("/".to_string(), |at| {
            if rest[at..].starts_with('?') { format!("/{}", &rest[at..]) } else { rest[at..].to_string() }
        }),
        None => "/".to_string(),
    };
    let mut out = format!("{} {path} HTTP/1.{}\r\n", head.method, head.version).into_bytes();
    for h in &head.headers {
        if is_for_the_proxy(&h.name) {
            continue;
        }
        out.extend_from_slice(h.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(&h.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Serves an upgrade request (WebSocket). The upstream client cannot hand over a connection
/// after `101`, so the proxy connects to the site itself, sends the client's head, records
/// the two heads as an exchange, and from there copies bytes both ways. When the upgrade
/// was to WebSocket and the site answered `101`, what was copied is also read as frames
/// and recorded (`raw/ws/NNNNNN.jsonl`); anything else is copied unread.
pub(crate) async fn tunnel_upgrade<IO: Io>(mut io: IO, mut head: RequestHead, scheme: &str, authority: Option<&str>, ctx: &ConnCtx) {
    let shared = &ctx.shared;
    let refuse = |reason: &str| simple_response(400, "Bad Request", reason, true);
    // A reverse proxy's upgrade goes to its target, whatever it names.
    let url = match &ctx.reverse {
        Some(listening) => listening.spec.url_for(&head.target),
        None => listener::request_url(&head, scheme, authority),
    };
    let url = match url {
        Ok(url) => url,
        Err(reason) => {
            listener::record_rejected(ctx, &head.method, &head.target, head.headers, &head.raw, &format!("{reason}; the proxy answered 400"));
            let _ = io.write_all(&refuse(&reason)).await;
            return;
        }
    };
    let https = url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"));
    let scheme = if https { "https" } else { "http" };
    let protocol = String::from_utf8_lossy(http1::header(&head.headers, "upgrade").unwrap_or_default()).into_owned();
    let meta = ExchangeMeta {
        client: ctx.client.clone(),
        host: host_of(&url),
        method: head.method.clone(),
        url: url.clone(),
        proto: format!("HTTP/1.{}", head.version),
        // Not the browser profile, and the record must not claim it.
        upstream: match shared.upstream_proxy.as_deref().and_then(via_label) {
            Some(via) => format!("{} via {via}", if https { "plain:rustls" } else { "plain:tcp" }),
            None => if https { "plain:rustls" } else { "plain:tcp" }.to_string(),
        },
        req_headers: head.headers.clone(),
        req_headers_normalised: false,
        req_head_raw: Some(head.raw.clone()),
        conn: ctx.conn.as_ref().and_then(|conn| conn.number()),
        stream: None,
    };
    let Ok(mut record) = shared.session.begin(meta) else { return };
    // What leaves is the target's head; the client's is on the record.
    if let Some(listening) = &ctx.reverse {
        crate::reverse::retarget(listening, &mut record, &head.method, &url, &mut head.headers);
    }
    // An upgrade is not sent through the upstream client, and of the rules only the block
    // list is applied to it: a blocked site is blocked for WebSockets too. What else would
    // have touched the request is named, and not done.
    let rules = shared.rules();
    if !rules.is_empty() {
        match rules.blocked(&head.method, &url) {
            Some((id, action)) => {
                record.rules(&[id.to_string()]);
                if action == crate::rules::BlockAction::Drop {
                    let _ = record.finish(Outcome::Failed(format!("dropped by rule {id}: the exchange was ended without an answer; nothing was sent to the site")));
                    return;
                }
                record.note(&format!("answered by the proxy: rule {id} answered 403; nothing was sent to the site"));
                let mut canned = crate::rules::Canned::text(403, &format!("blocked by rule {id}; the request was not sent to the site"));
                let mut answer = canned.body.clone();
                let _ = crate::rules::apply::record_canned(&mut record, &mut canned, false).await;
                canned.headers.push(Header::new("connection", b"close"));
                let head = http1::ResponseHead { status: 403, reason: "Forbidden".to_string(), version: 1, headers: canned.headers };
                answer.splice(0..0, http1::write_response_head(&head));
                let delivered = io.write_all(&answer).await.is_ok() && io.flush().await.is_ok();
                let _ = record.finish(if delivered { Outcome::Complete } else { Outcome::Incomplete });
                return;
            }
            None => {
                let mut asked = crate::rules::Outgoing::new(&head.method, &url, head.headers.clone());
                let _ = rules.on_request(&mut asked);
                if !asked.applied.is_empty() {
                    record.note(&format!(
                        "not applied: {} (an upgrade is sent by the proxy itself, as the client wrote it; of the rules only the block list is applied to it)",
                        asked.applied.join(", ")
                    ));
                }
            }
        }
    }
    for note in ctx.notes.iter().cloned().chain(http1::spelling_notes(&head)) {
        record.note(&note);
    }
    // The throttle, when one slows this request: its latency before the site's answer is
    // delivered, its bandwidth on what the connection then carries.
    let shaper = ctx.shaper(&head.method, &url);
    if let Some(shaper) = &shaper {
        record.rules(&["throttle".to_string()]);
        record.note(&shaper.note);
    }
    let for_the_proxy: Vec<&str> = head.headers.iter().filter(|h| is_for_the_proxy(&h.name)).map(|h| h.name.as_str()).collect();
    if !for_the_proxy.is_empty() {
        record.note(&format!("not forwarded to the site: {} (they are for the proxy)", for_the_proxy.join(", ")));
    }
    record.note(&format!(
        "upgrade to {protocol:?}: the proxy connected to the site itself ({}), not through the browser-emulating client",
        if https { "its own TLS client, rustls" } else { "plain TCP" }
    ));
    if let Some(note) = https.then(|| shared.upstream.cert_not_offered(&host_of(&url), "the proxy's own TLS client, which makes upgrades,")).flatten() {
        record.note(&note);
    }

    // The connection's record was given an identity when its handshake ended, before it
    // was known that its request would be this one. What the site sees for it is rustls.
    if let (true, Some(conn), Some(was)) = (https, &ctx.conn, &ctx.identity) {
        conn.identity(
            "plain",
            None,
            &format!(
                "the request on this connection was an upgrade to {protocol:?}: the proxy connected to the site itself with its own TLS \
                 client (rustls), not as {} (what the connection was to be shown as until then)",
                was.label()
            ),
        );
    }

    // The `dns` rule that resolves the host, when one does (the client did not choose an
    // address for it).
    if ctx.chosen_for(&url).is_none() {
        crate::listener::note_spoof(shared, &mut record, &url, None);
    }
    // The proxy is its own upstream client here; the head goes out once the site is reached.
    record.upstream_called();
    let hold_head = shaper.as_ref().filter(|shaper| !shaper.latency.is_zero()).map(|shaper| tokio::time::Instant::now() + shaper.latency);
    let connected = async {
        let (host, port) = url_target(&url, scheme).ok_or_else(|| other(format!("no host in {url:?}")))?;
        // At the address the client chose for the name, when it chose one.
        let at = ctx.chosen_for(&url).map_or_else(|| host.clone(), |addr| addr.ip().to_string());
        let tcp = tokio::time::timeout(shared.connect_timeout, dial(shared.upstream.resolver(), &at, port, shared.upstream_proxy.as_deref(), ctx.local_ok_at(&host, port)))
            .await
            .map_err(|_| other("connect timed out"))??;
        let reached = tcp.peer_addr().ok();
        // One allowance for the site's TLS handshake and its answer to the request.
        let answered = async {
            let mut site: Box<dyn Io> = if https {
                let config = site_tls_config(shared.extra_roots_pem.as_deref())?;
                Box::new(TlsConnector::from(config).connect(server_name(&host)?, tcp).await?)
            } else {
                Box::new(tcp)
            };
            site.write_all(&upgrade_head(&head, &url)).await?;
            site.flush().await?;
            let mut site = BufReader::new(site);
            let (response, raw) = http1::read_response_head(&mut site).await.map_err(|e| other(format!("the site's answer: {e}")))?;
            io::Result::Ok((site, response, raw, reached))
        };
        let allowed = shared.limits.handshake;
        tokio::time::timeout(allowed, answered)
            .await
            .map_err(|_| other(format!("the site did not answer the upgrade request within {} s", allowed.as_secs_f32())))?
    }
    .await;
    let (site, response, raw, reached) = match connected {
        Ok(parts) => parts,
        Err(e) => {
            let error = e.to_string();
            if error.contains(LOCAL_TARGET_REFUSED) {
                record.note("the proxy answered 403 Forbidden: nothing was sent anywhere");
                let _ = io.write_all(&simple_response(403, "Forbidden", &error, true)).await;
                let _ = io.flush().await;
                let _ = record.finish(Outcome::Failed(error));
                return;
            }
            record.note("the proxy answered 502 Bad Gateway: there is no response from the site");
            let _ = io.write_all(&simple_response(502, "Bad Gateway", &error, true)).await;
            let _ = io.flush().await;
            let _ = record.finish(Outcome::Failed(error));
            return;
        }
    };

    // Here the response head is the site's own bytes: nothing normalised them.
    ctx.site_addr(&mut record, reached);
    let res_headers: Vec<Header> = response.headers.iter().map(|h| Header::new(&h.name, &h.value)).collect();
    // Only what both sides agreed is WebSocket is read as WebSocket. Declared after the
    // exchange's writer, so that it ends first (its `close` line, then the exchange's)
    // also when this task is dropped where it stands.
    let websocket = response.status == 101 && protocol.trim().eq_ignore_ascii_case("websocket");
    let frames = websocket.then(|| crate::ws::Recorder::open(&shared.session, &record, &crate::ws::extensions(&res_headers))).flatten();
    record.response_head(response.status, res_headers);
    if let Some(at) = hold_head {
        tokio::time::sleep_until(at).await;
    }
    if io.write_all(&raw).await.is_err() || io.flush().await.is_err() {
        drop(frames);
        let _ = record.finish(Outcome::Incomplete);
        return;
    }
    let (up, down) = (AtomicU64::new(0), AtomicU64::new(0));
    let buffered = Bytes::copy_from_slice(site.buffer());
    copy_both(io, Rewind::new(site.into_inner(), buffered), &up, &down, frames.as_ref(), shaper.as_ref(), None).await;
    let carried = format!(
        "after the response head the connection carried {} bytes from the client and {} bytes from the site",
        up.load(Ordering::Relaxed),
        down.load(Ordering::Relaxed)
    );
    match frames {
        Some(frames) => {
            record.note(&format!("{carried}: {}", frames.summary()));
            if let Some(failed) = frames.failed() {
                record.recording_failed(&failed);
            }
        }
        None => record.note(&format!("{carried}; they are not recorded")),
    }
    let _ = record.finish(Outcome::Complete);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn wildcard_patterns_match_subdomains_only() {
        let none: Vec<String> = Vec::new();
        assert!(intercepts("example.com", &none, &none));

        let pass = list(&["*.bank.test", "pinned.test"]);
        assert!(!intercepts("www.bank.test", &pass, &none));
        assert!(!intercepts("a.b.bank.test", &pass, &none));
        assert!(!intercepts("WWW.Bank.Test", &pass, &none));
        // The suffix itself is not a subdomain of itself, and a longer name is another site.
        assert!(intercepts("bank.test", &pass, &none));
        assert!(intercepts("notbank.test", &pass, &none));
        assert!(intercepts("bank.test.evil", &pass, &none));
        assert!(!intercepts("pinned.test", &pass, &none));
        assert!(intercepts("sub.pinned.test", &pass, &none));

        let focus = list(&["shop.test", "*.cdn.test"]);
        assert!(intercepts("shop.test", &none, &focus));
        assert!(intercepts("img.cdn.test", &none, &focus));
        assert!(!intercepts("other.test", &none, &focus));
        assert!(!intercepts("cdn.test", &none, &focus));
        // Passthrough wins over focus.
        assert!(!intercepts("shop.test", &list(&["shop.test"]), &focus));
    }

    #[test]
    fn a_host_that_is_not_ascii_is_matched_without_a_panic() {
        let none: Vec<String> = Vec::new();
        // The cut for the suffix falls inside a character of the host.
        let pass = list(&["*.abc", "*.é.test", "bücher.test"]);
        assert!(intercepts("aaéé", &pass, &none));
        assert!(intercepts("ééé", &pass, &none));
        assert!(!intercepts("x.é.test", &pass, &none));
        assert!(!intercepts("bücher.test", &pass, &none));
        assert!(intercepts("é.test", &pass, &none));
        assert!(!intercepts("日本.abc", &pass, &none));
    }

    /// What a site chose is kept per site and ALPN list offered, and a site at an address
    /// a client chose is another site than the name alone: the side that answers clients
    /// and the side that asks sites must name them alike, however an address is written.
    #[test]
    fn what_a_site_chose_is_kept_by_site_and_alpn_list() {
        use crate::upstream::HttpVersion;
        assert_eq!(AlpnCache::site("Shop.Test", "shop.test", 443), "shop.test:443");
        assert_eq!(AlpnCache::site("shop.test", "192.0.2.7", 8443), "shop.test@192.0.2.7:8443");
        assert_eq!(AlpnCache::site("shop.test", "0:0:0:0:0:0:0:1", 443), AlpnCache::site("shop.test", "::1", 443));
        assert_eq!(AlpnCache::site("::1", "0:0:0:0:0:0:0:1", 443), "::1:443");

        let cache = AlpnCache::default();
        let site = AlpnCache::site("shop.test", "shop.test", 443);
        assert_eq!(cache.chosen(&site, "h2,http/1.1"), None);
        cache.chose(&site, "h2,http/1.1", HttpVersion::H1);
        assert_eq!(cache.chosen(&site, "h2,http/1.1"), Some(HttpVersion::H1));
        // Another list, another port, an address of the client's choosing: not known.
        assert_eq!(cache.chosen(&site, "http/1.1"), None);
        assert_eq!(cache.chosen(&AlpnCache::site("shop.test", "shop.test", 8443), "h2,http/1.1"), None);
        assert_eq!(cache.chosen(&AlpnCache::site("shop.test", "192.0.2.7", 443), "h2,http/1.1"), None);
        // The last choice seen counts.
        cache.chose(&site, "h2,http/1.1", HttpVersion::H2);
        assert_eq!(cache.chosen(&site, "h2,http/1.1"), Some(HttpVersion::H2));

        // Learned under `dns` rules, forgotten when they change: the name may be another
        // site now. Rules set again unchanged are no change.
        let resolver = Arc::new(crate::spoof::Resolver::default());
        let cache = AlpnCache::new(resolver.clone());
        cache.chose(&site, "h2,http/1.1", HttpVersion::H1);
        cache.sites.lock().unwrap().insert(site.clone(), Arc::default());
        resolver.set(Vec::new());
        assert_eq!(cache.chosen(&site, "h2,http/1.1"), Some(HttpVersion::H1));
        let rules = crate::rules::Rules::from_json(&serde_json::json!({"version": 1, "dns": [{"host": "shop.test", "to": "127.0.0.1"}]})).unwrap();
        resolver.set(crate::rules::Active::compile(rules).unwrap().dns().to_vec());
        assert_eq!(cache.chosen(&site, "h2,http/1.1"), None);
        assert!(cache.sites.lock().unwrap().is_empty());
    }

    /// Every address of this machine is one of its own services' addresses: a device
    /// that reaches the LAN address of this Mac through the proxy reaches what listens on
    /// all interfaces here (ssh, screen sharing, a dev server).
    #[test]
    fn this_machines_own_addresses_are_local_targets() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let own = [ip("192.0.2.44"), ip("2001:db8::44")];
        for mine in ["192.0.2.44", "2001:db8::44", "::ffff:192.0.2.44"] {
            assert!(is_local_target_among(ip(mine), &own), "{mine}");
        }
        for other in ["192.0.2.45", "2001:db8::45", "8.8.8.8"] {
            assert!(!is_local_target_among(ip(other), &own), "{other}");
        }
        // The real list: loopback is among them, and so is the address this Mac would send
        // from to the internet, when it has one.
        let real = interface_addresses();
        assert!(real.contains(&ip("127.0.0.1")), "{real:?}");
        match crate::wg::default_host() {
            Some(lan) => {
                assert!(real.contains(&lan), "{lan} is not among {real:?}");
                assert!(is_local_target(lan), "{lan}");
            }
            None => eprintln!("this machine has no address with a default route: only the injected list was tested"),
        }
    }

    #[test]
    fn local_targets_are_told_from_the_network() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        for local in ["127.0.0.1", "127.8.9.1", "::1", "169.254.169.254", "fe80::1", "febf::1", "0.0.0.0", "::", "::ffff:127.0.0.1", "::ffff:169.254.1.1"] {
            assert!(is_local_target_among(ip(local), &[]), "{local}");
        }
        for other in ["10.0.0.5", "192.168.1.1", "172.16.0.1", "8.8.8.8", "2001:db8::1", "fec0::1", "::ffff:10.0.0.5", "128.0.0.1"] {
            assert!(!is_local_target_among(ip(other), &[]), "{other}");
        }
        assert!(is_localhost_name("localhost") && is_localhost_name("LocalHost.") && is_localhost_name("a.localhost"));
        assert!(!is_localhost_name("localhost.example.com") && !is_localhost_name("notlocalhost"));

        // By default only a client on this machine is taken to them.
        use LocalTargets::*;
        for peer in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(local_targets_allowed(FromLoopbackOnly, ip(peer)), "{peer}");
            assert!(!local_targets_allowed(Never, ip(peer)));
        }
        for peer in ["192.168.1.20", "10.0.0.7", "fe80::2", "2001:db8::9"] {
            assert!(!local_targets_allowed(FromLoopbackOnly, ip(peer)), "{peer}");
            assert!(local_targets_allowed(Always, ip(peer)));
        }
        assert!(local_target_refusal("127.0.0.1:22").starts_with(LOCAL_TARGET_REFUSED));
    }

    #[test]
    fn the_site_is_the_hellos_name_then_the_name_asked_for_then_the_address() {
        // A name the tunnel was asked for is the site, whatever else is known.
        assert_eq!(site_of("shop.test", Some("other.test"), Some("asked.test")), "shop.test");
        // An address: SNI first, the remembered name second, the address last.
        assert_eq!(site_of("192.0.2.7", Some("sni.test"), Some("asked.test")), "sni.test");
        assert_eq!(site_of("192.0.2.7", None, Some("asked.test")), "asked.test");
        assert_eq!(site_of("192.0.2.7", None, None), "192.0.2.7");
        assert_eq!(site_of("2001:db8::7", Some("sni.test"), None), "sni.test");
        // Requests for the site go where the client connected, when that was an address.
        assert_eq!(chosen_address("192.0.2.7", "asked.test", 8443).as_deref(), Some(&("asked.test".to_string(), "192.0.2.7:8443".parse().unwrap())));
        assert_eq!((chosen_address("192.0.2.7", "192.0.2.7", 443), chosen_address("shop.test", "shop.test", 443)), (None, None));
    }

    #[test]
    fn first_bytes_tell_what_a_tunnel_carries() {
        assert!(classify(b"").is_none());
        assert!(matches!(classify(&[0x16, 0x03, 0x01]), Some(First::Tls)));
        assert!(classify(b"GE").is_none());
        assert!(matches!(classify(b"GET /"), Some(First::Http)));
        assert!(matches!(classify(b"OPTIONS * HTTP/1.1"), Some(First::Http)));
        assert!(matches!(classify(b"SSH-2.0-OpenSSH"), Some(First::Other)));
        assert!(matches!(classify(&[0x00, 0xff]), Some(First::Other)));
        assert!(matches!(classify(b"ABCDEFGHIJKLMNOPQ"), Some(First::Other)));
        assert!(matches!(classify(b"A "), Some(First::Other)));
    }

    /// A ClientHello of `len` bytes of body that the fingerprint crate takes apart: no
    /// session id, one cipher suite, and one extension that fills the rest.
    fn hello_message(len: usize) -> Vec<u8> {
        let filler = len - (2 + 32 + 1 + 4 + 2 + 2 + 4);
        let mut body = vec![3, 3];
        body.extend([5u8; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend(((filler + 4) as u16).to_be_bytes());
        body.extend([0xff, 0xee]);
        body.extend((filler as u16).to_be_bytes());
        body.extend(std::iter::repeat_n(0xab, filler));
        assert_eq!(body.len(), len);
        let mut message = vec![1];
        message.extend(&(len as u32).to_be_bytes()[1..]);
        message.extend(body);
        message
    }

    /// `message` as TLS records that carry `size` bytes each.
    fn records(message: &[u8], size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for part in message.chunks(size) {
            out.extend([0x16, 3, 1]);
            out.extend((part.len() as u16).to_be_bytes());
            out.extend(part);
        }
        out
    }

    /// What `read_hello` makes of `writes`, each sent after the one before was taken, and
    /// then silence: how it ended, and every byte it took from the client.
    async fn hello_from(writes: Vec<Vec<u8>>, patience: Duration) -> (HelloRead, Vec<u8>) {
        let (mut client, mut ours) = tokio::io::duplex(1 << 20);
        let sending = tokio::spawn(async move {
            for write in writes {
                client.write_all(&write).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Open and silent, as a client is that waits for the ServerHello.
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(client);
        });
        let mut first = BytesMut::new();
        let read = tokio::time::timeout(Duration::from_secs(10), read_hello(&mut ours, &mut first, patience)).await.expect("read_hello did not return");
        sending.abort();
        (read, first.to_vec())
    }

    #[tokio::test]
    async fn a_hello_is_read_whole_however_it_is_cut() {
        let patience = Duration::from_secs(5);
        // One record, one write.
        let message = hello_message(300);
        let stream = records(&message, 16384);
        let (read, first) = hello_from(vec![stream.clone()], patience).await;
        assert!(matches!(&read, HelloRead::Whole(hello) if hello.raw == message));
        assert_eq!(first, stream);

        // Byte by byte, in records of seven bytes: the first carries the handshake header.
        let stream = records(&message, 7);
        let (read, first) = hello_from(stream.chunks(40).map(<[u8]>::to_vec).collect(), patience).await;
        assert!(matches!(&read, HelloRead::Whole(hello) if hello.raw == message));
        // What is replayed to the TLS library is what the client sent, to the byte.
        assert_eq!(first, stream);

        // Records so small that the first does not even hold the handshake header.
        let small = hello_message(60);
        let stream = records(&small, 3);
        let (read, first) = hello_from(vec![stream[..5].to_vec(), stream[5..11].to_vec(), stream[11..].to_vec()], patience).await;
        assert!(matches!(&read, HelloRead::Whole(hello) if hello.raw == small));
        assert_eq!(first, stream);

        // Over 16 KB: three and four records, cut at odd places.
        for len in [40_000, 60_000] {
            let message = hello_message(len);
            let stream = records(&message, 16384);
            let writes = vec![stream[..3].to_vec(), stream[3..16000].to_vec(), stream[16000..33001].to_vec(), stream[33001..].to_vec()];
            let (read, first) = hello_from(writes, patience).await;
            assert!(matches!(&read, HelloRead::Whole(hello) if hello.raw == message), "{len}");
            assert_eq!(first, stream);
        }

        // What follows the hello at once (early data) is kept for whoever reads next.
        let mut stream = records(&hello_message(300), 16384);
        stream.extend([0x17, 3, 3, 0, 2, 9, 9]);
        let (read, first) = hello_from(vec![stream.clone()], patience).await;
        assert!(matches!(read, HelloRead::Whole(_)));
        assert_eq!(first, stream);
    }

    #[tokio::test]
    async fn the_wait_for_a_hello_is_bounded() {
        // A hello that stops half-way: given up on after the patience, with what came kept.
        let stream = records(&hello_message(300), 16384);
        let started = Instant::now();
        let (read, first) = hello_from(vec![stream[..100].to_vec()], Duration::from_millis(200)).await;
        assert!(matches!(read, HelloRead::Stalled));
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert_eq!(first, &stream[..100]);

        // One that is not a ClientHello is known as such without waiting for more.
        let (read, _) = hello_from(vec![vec![0x16, 3, 1, 0, 5, 2, 0, 0, 1, 0]], Duration::from_secs(5)).await;
        assert!(matches!(read, HelloRead::Invalid));

        // One that claims to be longer than a hello can be: not read beyond the bound.
        let mut endless = vec![0x16, 3, 1, 0x40, 0, 1, 0xff, 0xff, 0xff];
        endless.extend(std::iter::repeat_n(0u8, 16384 - 4));
        for _ in 0..20 {
            endless.extend([0x16, 3, 1, 0x40, 0]);
            endless.extend(std::iter::repeat_n(0u8, 16384));
        }
        let (read, first) = hello_from(vec![endless], Duration::from_secs(5)).await;
        assert!(matches!(read, HelloRead::TooLong));
        assert!((MAX_HELLO..MAX_HELLO + 16 * 1024).contains(&first.len()), "{} bytes were taken", first.len());

        // One cut into more records than there is patience for: its bytes are not parsed
        // again and again for ever.
        // (All but its last bytes in one record, then those a byte a record, one a write.)
        let message = hello_message(2000);
        let mut writes = vec![records(&message[..1900], 16384)];
        writes.extend(message[1900..].iter().map(|byte| vec![0x16, 3, 1, 0, 1, *byte]));
        assert!(writes.len() > MAX_HELLO_TRIES + 20);
        let (read, first) = hello_from(writes, Duration::from_secs(5)).await;
        assert!(matches!(read, HelloRead::TooLong));
        // Looked at from the length the hello gave itself on, that many times.
        assert!(first.len() < hello_needs(&first) + 6 * (MAX_HELLO_TRIES + 2), "{} bytes were taken", first.len());

        // The connection ending before the hello has.
        let (mut client, mut ours) = tokio::io::duplex(4096);
        client.write_all(&stream[..50]).await.unwrap();
        drop(client);
        let mut first = BytesMut::new();
        assert!(matches!(read_hello(&mut ours, &mut first, Duration::from_secs(5)).await, HelloRead::Closed));
    }

    /// Review finding A3: bytes that begin like a TLS record and are no ClientHello, but
    /// name a length that never comes, were waited on for the whole patience (30 s on a
    /// tunnel) before being passed on.
    #[tokio::test]
    async fn what_is_no_client_hello_is_known_before_its_claimed_length_has_come() {
        let samples: [(&str, &[u8]); 3] = [
            ("a record version that TLS does not have", &[0x16, 9, 9, 0, 0x10, 7, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ("a handshake message that is no ClientHello", &[0x16, 3, 1, 0, 0x10, 2, 0, 3, 0xe8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ("the same with nothing after its header", &[0x16, 3, 1, 0, 0x10, 2, 0, 3, 0xe8]),
        ];
        for (what, bytes) in samples {
            let started = Instant::now();
            let (read, first) = hello_from(vec![bytes.to_vec()], Duration::from_secs(5)).await;
            assert!(matches!(read, HelloRead::Invalid), "{what}: waited on as if it were a hello");
            assert!(started.elapsed() < Duration::from_secs(2), "{what}: known only after {:?}", started.elapsed());
            assert_eq!(first, bytes, "{what}");
        }
        // A real hello that is not whole yet is still waited for.
        let stream = records(&hello_message(300), 16384);
        let (read, _) = hello_from(vec![stream[..20].to_vec(), stream[20..].to_vec()], Duration::from_secs(5)).await;
        assert!(matches!(read, HelloRead::Whole(_)));
    }

    #[test]
    fn upstream_proxy_urls_are_taken_apart() {
        let via = parse_via("http://user:p%40ss@proxy.test:3128").unwrap();
        assert!(!via.socks);
        assert_eq!((via.host.as_str(), via.port), ("proxy.test", 3128));
        assert_eq!(via.user, Some(("user".to_string(), "p@ss".to_string())));
        let via = parse_via("socks5h://127.0.0.1:1080/").unwrap();
        assert!(via.socks && via.user.is_none());
        assert_eq!(parse_via("socks5://proxy.test").unwrap().port, 1080);
        assert!(parse_via("https://proxy.test:443").is_err());
        assert!(parse_via("proxy.test:8080").is_err());
    }

    #[test]
    fn upgrade_head_is_origin_form_in_the_clients_spelling() {
        let head = RequestHead {
            method: "GET".to_string(),
            target: "http://site.test/chat?x=1".to_string(),
            version: 1,
            headers: vec![
                Header::new("hOst", b"site.test"),
                Header::new("Proxy-Connection", b"keep-alive"),
                Header::new("UPGRADE", b"websocket"),
                Header::new("Connection", b"Upgrade"),
            ],
            raw: Vec::new(),
        };
        assert!(is_upgrade(&head));
        assert_eq!(
            String::from_utf8(upgrade_head(&head, "http://site.test/chat?x=1")).unwrap(),
            "GET /chat?x=1 HTTP/1.1\r\nhOst: site.test\r\nUPGRADE: websocket\r\nConnection: Upgrade\r\n\r\n"
        );
        assert!(upgrade_head(&head, "http://site.test?x=1").starts_with(b"GET /?x=1 HTTP/1.1\r\n"));
        assert!(upgrade_head(&head, "http://site.test").starts_with(b"GET / HTTP/1.1\r\n"));
        assert_eq!(url_target("https://site.test/x", "https"), Some(("site.test".to_string(), 443)));
        assert_eq!(url_target("http://[::1]:8080/x", "http"), Some(("::1".to_string(), 8080)));
    }
}
