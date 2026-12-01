//! The site-facing side: every request is forwarded through `wreq`, a browser-emulating
//! client on BoringSSL. Which client a request goes through is the **identity** of the
//! client connection it came on ([`Identity`]): by default the mirror of that client
//! (`mirror.rs`), a built-in profile of its browser family when it cannot be mirrored, or
//! one fixed profile, or no emulation at all.
//!
//! **Whose connections.** A mirrored client connection has `wreq::Client`s of its own, kept
//! by its [`ClientIdentity`] for as long as that connection and its requests last: two
//! client connections never share a connection to a site, however alike their hellos are,
//! and a client's second connection is a second handshake at the site, as it would be
//! without the proxy. Profiles and the plain client are one `wreq::Client` per profile for
//! all clients (and per way of resolving names), a bounded number of them.
//!
//! `mirrored` is only said of an identity that was **rehearsed**: one ClientHello made from
//! the very options the client would be built with is sent to a listener of this process
//! on loopback and compared with the client's, part by part ([`crate::mirror::difference`]).
//! Nothing leaves the machine for it, and nothing is claimed that was not seen. And it is
//! said per request: the upstream library names the host of a request's URL in its hello,
//! so the mirror is the client's hello only for requests to the site that hello names (to
//! any host, when it names none and the mirror is told to name none). A request to another
//! host on the same client connection goes out as the nearest profile, and says so.
//!
//! What the client is and is not allowed to do on its own:
//!
//! - it adds no headers (the profile's default headers are off, per request and per client),
//!   follows no redirects, keeps no cookies and decompresses nothing — the features for the
//!   last two are not even compiled in;
//! - it uses the upstream proxy it was given and nothing else: with none configured,
//!   environment and system proxy settings are switched off, so the proxy can never be
//!   pointed at itself;
//! - it speaks the HTTP version the client spoke. Forcing a version also narrows the ALPN
//!   it offers to that one protocol: fine for a profile, wrong for a mirror, whose ALPN
//!   list must be the client's. A mirrored request therefore forces nothing and is checked
//!   afterwards: a site that answers in another version than the client speaks is a failed
//!   exchange (the response is not passed on; the library gives no way to learn the site's
//!   choice before the request is on its way). What the site chose is then known
//!   ([`crate::tls::AlpnCache`], by site and ALPN list): client connections that begin
//!   afterwards are answered in that version, and on connections that speak the other one
//!   nothing more is sent to that site.
//!
//! Headers go out in the client's order and spelling through `OrigHeaderMap`. That map is
//! keyed by name: several lines of one name leave together, spelled like the first. When
//! that is not what the client sent, [`UpstreamResponse::reordered`] says so. An HTTP/2 or
//! HTTP/3 request may carry its cookie in several lines; where the site may take it in
//! HTTP/1.1, which has a request carry one Cookie field, they leave joined with "; " (RFC
//! 9113 8.2.3, RFC 9114 4.2.1), and [`UpstreamResponse::notes`] says so.
//!
//! **HTTP/3 over QUIC** (`--h3-upstream quic`, [`Upstream::send_quic`]): the HTTP/3 requests
//! the QUIC side reads can go to sites over QUIC instead, through a plain `quinn` + `h3`
//! client on rustls — no browser emulation exists for QUIC in Rust yet, and every such
//! exchange is labelled `plain-quic`. One QUIC connection per site name and address,
//! reused while it lives, at most [`MAX_CLIENTS`] of them while one is idle to let go of
//! (a connection that carries a response is never let go of: then more are opened, up to
//! [`MAX_QUIC_CONNECTIONS`], and the exchange says so); the same roots as for TCP; never
//! through an upstream proxy (QUIC cannot go through an HTTP or SOCKS proxy: refused at
//! start). Header fields go out as an `http` map, grouped by name.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use wreq::header::{HeaderMap, HeaderName, HeaderValue, OrigHeaderMap};
use wreq_util::{Emulation, Profile};

use crate::connstore::ClientFacts;
use crate::http1::Header;
use crate::mirror::{self, Built, Mirror};

/// A body on its way through: pieces as they arrive.
pub type BodyStream = Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>;

/// A body that is already there, as a [`BodyStream`].
pub fn body_from(bytes: impl Into<Bytes>) -> BodyStream {
    let bytes = bytes.into();
    Box::pin(futures_util::stream::iter((!bytes.is_empty()).then_some(Ok(bytes))))
}

/// Where a response's trailers are put once its body has been read to the end. `None`
/// until then, and for good when the site sent none.
pub type Trailers = Arc<Mutex<Option<Vec<Header>>>>;

/// A response body read frame by frame: the data frames are the stream's items, a
/// trailers frame goes into the slot beside it. (`Response::bytes_stream` yields the data
/// frames only and drops the trailers without a word.)
struct Frames {
    response: Pin<Box<wreq::Response>>,
    trailers: Trailers,
    /// The identity the request went out with, and with it a mirror's client: kept until
    /// the body has been read or let go of, though the client connection may have ended.
    _identity: Arc<ClientIdentity>,
}

impl Stream for Frames {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            let frame = match http_body::Body::poll_frame(self.response.as_mut(), cx) {
                Poll::Ready(Some(Ok(frame))) => frame,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(io::Error::other(chain(&e))))),
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            };
            match frame.into_data() {
                // An empty piece says nothing, and written as a chunk it would end the body.
                Ok(data) if data.is_empty() => {}
                Ok(data) => return Poll::Ready(Some(Ok(data))),
                Err(frame) => {
                    if let Ok(fields) = frame.into_trailers() {
                        let fields = fields.iter().map(|(name, value)| Header::new(name.as_str(), value.as_bytes())).collect();
                        *self.trailers.lock().unwrap_or_else(|e| e.into_inner()) = Some(fields);
                    }
                }
            }
        }
    }
}

pub const DEFAULT_PROFILE: &str = "chrome_149";

/// How many upstream clients are kept for profiles and the plain client: one per profile,
/// way of resolving names, and address a client chose itself. Beyond it the one unused
/// longest is let go of, with its idle connections (a request in flight keeps its own
/// until it is done). A mirrored client connection's are its own and not counted here:
/// they go when it does.
const MAX_CLIENTS: usize = 64;

/// How many QUIC connections to sites there may be when every one of [`MAX_CLIENTS`] carries
/// a response: beyond, a request to a new site is not sent.
const MAX_QUIC_CONNECTIONS: usize = 4 * MAX_CLIENTS;

/// How many rehearsal results are remembered (per hello shape and site name).
const MAX_REHEARSED: usize = 256;

/// How long a rehearsal may take: a connection to this process and one flight on it.
const REHEARSAL_TIMEOUT: Duration = Duration::from_secs(3);

/// Request headers that belong to the hop between the client and this proxy.
const HOP_BY_HOP: [&str; 7] =
    ["proxy-connection", "proxy-authorization", "connection", "keep-alive", "te", "upgrade", "transfer-encoding"];

/// Which identity requests to sites get.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Identity {
    /// The client's own, built from its ClientHello and HTTP/2 opening; the nearest
    /// built-in profile of its browser family when that cannot be done, no emulation when
    /// it is of no family.
    #[default]
    Mirror,
    /// One `wreq-util` profile for every client, by name, e.g. `chrome_149`.
    Profile(String),
    /// No emulation: the upstream library as it is.
    Plain,
}

/// `--client-cert HOST_PATTERN=CERT.pem,KEY.pem`: a certificate offered to the sites whose
/// host the pattern names (an exact name or `*.suffix`), when they ask for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCert {
    pub pattern: String,
    /// The certificate (PEM), followed by the certificates of its chain when there are any.
    pub cert: std::path::PathBuf,
    /// Its private key (PKCS#8 PEM). Must be readable by its owner alone (0600).
    pub key: std::path::PathBuf,
}

impl ClientCert {
    /// Reads `HOST_PATTERN=CERT.pem,KEY.pem`.
    pub fn parse(spec: &str) -> Result<ClientCert, String> {
        let wrong = || format!("{spec:?}: HOST_PATTERN=CERT.pem,KEY.pem, e.g. *.shop.example=client.pem,client-key.pem");
        let (pattern, files) = spec.split_once('=').ok_or_else(wrong)?;
        let (cert, key) = files.split_once(',').ok_or_else(wrong)?;
        let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        let name = pattern.strip_prefix("*.").unwrap_or(&pattern);
        if name.is_empty() || name.contains(['*', '/', ':', ' ', '@']) || cert.is_empty() || key.is_empty() {
            return Err(wrong());
        }
        Ok(ClientCert { pattern, cert: cert.into(), key: key.into() })
    }

    /// Whether the pattern names `host`: exactly, or as `*.suffix` any name below `suffix`.
    pub fn names(&self, host: &str) -> bool {
        crate::tls::pattern_matches(&self.pattern, host.trim_end_matches('.'))
    }
}

/// A client certificate as it is offered: loaded once, at start.
struct Loaded {
    given: ClientCert,
    identity: wreq::tls::trust::Identity,
    /// What the record calls it: `CN=client.test (/path/cert.pem)`.
    said: String,
}

/// Reads a client certificate and its key, or says why they cannot be used: a key others
/// may read (not 0600), one that is not PKCS#8, a certificate that is none, two that do not
/// belong together.
fn load(given: &ClientCert) -> Result<Loaded, UpstreamError> {
    use std::os::unix::fs::PermissionsExt;
    let (cert, key) = (&given.cert, &given.key);
    let refused = |why: String| UpstreamError::Config(format!("--client-cert {}={},{}: {why}", given.pattern, cert.display(), key.display()));
    let meta = std::fs::metadata(key).map_err(|e| refused(format!("{}: {e}", key.display())))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(refused(format!(
            "the key file {} can be read by others (mode {mode:o}): a private key must be its owner's alone. `chmod 600 {}` and start again",
            key.display(),
            key.display()
        )));
    }
    let key_pem = crate::files::read_regular(key).map_err(|e| refused(format!("{}: {e}", key.display())))?;
    let cert_pem = crate::files::read_regular(cert).map_err(|e| refused(format!("{}: {e}", cert.display())))?;
    if !key_pem.trim_ascii_start().starts_with(b"-----BEGIN PRIVATE KEY-----") {
        return Err(refused(format!(
            "the key {} is not a PKCS#8 key (-----BEGIN PRIVATE KEY-----), the one form that is taken: `openssl pkcs8 -topk8 -nocrypt -in {} -out key8.pem`",
            key.display(),
            key.display()
        )));
    }
    let first = <rustls::pki_types::CertificateDer as rustls::pki_types::pem::PemObject>::pem_slice_iter(&cert_pem).next();
    let der = match first {
        Some(Ok(der)) => der,
        _ => return Err(refused(format!("{} holds no PEM certificate", cert.display()))),
    };
    let subject = x509_parser::parse_x509_certificate(&der)
        .map(|(_, parsed)| parsed.subject().to_string())
        .map_err(|e| refused(format!("{}: the certificate cannot be read ({e})", cert.display())))?;
    let identity = wreq::tls::trust::Identity::from_pkcs8_pem(&cert_pem, &key_pem).map_err(|e| refused(chain(&e)))?;
    // The TLS library checks the key against the certificate when a client is made with
    // them: better now than at the first site that asks.
    wreq::Client::builder()
        .tls_identity(identity.clone())
        .no_proxy()
        .build()
        .map_err(|e| refused(format!("the certificate and the key do not belong together ({})", chain(&e))))?;
    Ok(Loaded { given: given.clone(), identity, said: format!("{} ({})", if subject.is_empty() { "a certificate without a subject".to_string() } else { subject }, cert.display()) })
}

#[derive(Debug, Clone)]
pub struct UpstreamConfig {
    pub identity: Identity,
    /// `http://…`, `socks5://…`: every connection to a site goes through it.
    pub proxy: Option<String>,
    /// PEM certificates trusted in addition to the default roots (`--upstream-ca`; local
    /// test origins).
    pub extra_roots_pem: Option<String>,
    pub connect_timeout: Duration,
    /// Client certificates, each offered to the sites its pattern names; the first that
    /// names a host is its. Loaded once, at start.
    pub client_certs: Vec<ClientCert>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        UpstreamConfig {
            identity: Identity::default(),
            proxy: None,
            extra_roots_pem: None,
            connect_timeout: Duration::from_secs(30),
            client_certs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    H1,
    H2,
    /// Only what the QUIC client of `--h3-upstream quic` speaks with sites.
    H3,
}

impl HttpVersion {
    /// `HTTP/1.1`, `HTTP/2.0` or `HTTP/3`, as a session records it.
    pub fn as_str(self) -> &'static str {
        match self {
            HttpVersion::H1 => "HTTP/1.1",
            HttpVersion::H2 => "HTTP/2.0",
            HttpVersion::H3 => "HTTP/3",
        }
    }
}

pub struct UpstreamRequest {
    pub method: String,
    /// Absolute: `http://…` or `https://…`.
    pub url: String,
    /// The version the client speaks; the site is spoken to in the same.
    pub version: HttpVersion,
    /// As the client sent them. Hop-by-hop headers (the fixed ones and those the client
    /// named in `Connection`; not `te: trailers` on HTTP/2) and HTTP/2 pseudo-headers
    /// (`:name`) are left out here, not by the caller; [`not_forwarded_note`] says which. A `Content-Length` among them is forwarded as it is
    /// and frames the body; without one the body goes out chunked (HTTP/1).
    pub headers: Vec<Header>,
    pub body: Option<BodyStream>,
    /// Whether the request may go to a loopback, link-local or unspecified address. False
    /// for a client that came over the network: the request is then refused with
    /// [`UpstreamError::LocalTarget`] before anything is sent, judged after resolution.
    pub allow_local: bool,
    /// The address to connect to for the URL's host, when the client chose one itself (a
    /// tunnel asked for by address, the site named in the ClientHello). The name still goes
    /// into TLS and the request; only its resolution is the client's, not the proxy's.
    /// Through an upstream proxy this cannot be kept (see [`UpstreamResponse::remote_addr`]).
    pub connect_to: Option<SocketAddr>,
    /// The identity of the client connection the request came on. `None`: the fixed
    /// profile, or no emulation when there is none (a request that came without TLS).
    pub identity: Option<Arc<ClientIdentity>>,
}

pub struct UpstreamResponse {
    pub status: u16,
    pub version: HttpVersion,
    /// As the client library hands them over: names lower-cased, grouped by name.
    pub headers: Vec<Header>,
    pub body: BodyStream,
    /// The fields the site sent after the body. Filled once `body` has ended.
    pub trailers: Trailers,
    /// Why the head sent differs from the client's in its order, when it had to.
    pub reordered: Option<String>,
    /// What else the record must say of how the request went out (the client's cookie
    /// lines left joined into one; the QUIC client opened a connection beyond its usual
    /// number).
    pub notes: Vec<String>,
    /// Where the connection the request went over leads: the site, or the upstream proxy
    /// when one is configured.
    pub remote_addr: Option<SocketAddr>,
    /// Informational responses (1xx: `103 Early Hints`) the site sent before this one, in
    /// order. Only the QUIC client hands them over; the TCP client keeps them to itself.
    pub informational: Vec<(u16, Vec<Header>)>,
}

#[derive(Debug)]
pub enum UpstreamError {
    /// Not a profile this build knows; `valid` is all that it does.
    UnknownProfile { given: String, valid: Vec<String> },
    /// The client could not be built from the configuration (proxy URL, extra roots).
    Config(String),
    /// The request cannot be expressed (method, URL, a header name or value).
    Request(String),
    /// Connecting, the TLS handshake or the exchange itself failed.
    Send(String),
    /// The target is on this machine (or link-local) and the client may not be taken there.
    /// Nothing was sent.
    LocalTarget(String),
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpstreamError::UnknownProfile { given, valid } => {
                // The newest of each family is what one is most likely to want.
                let mut some: Vec<&str> = Vec::new();
                for family in ["chrome_", "firefox_", "safari_", "edge_", "opera_", "okhttp_"] {
                    if let Some(last) = valid.iter().rfind(|name| name.starts_with(family)) {
                        some.push(last);
                    }
                }
                write!(f, "unknown profile {given:?}; valid names include {} ({} in all)", some.join(", "), valid.len())
            }
            UpstreamError::Config(why) => write!(f, "upstream configuration: {why}"),
            UpstreamError::Request(why) => write!(f, "request cannot be forwarded: {why}"),
            UpstreamError::Send(why) => write!(f, "upstream: {why}"),
            UpstreamError::LocalTarget(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for UpstreamError {}

/// Every profile name this build knows, in `wreq-util`'s order.
pub fn profile_names() -> Vec<String> {
    Profile::VARIANTS.iter().filter_map(|p| profile_name(*p)).collect()
}

fn profile_name(profile: Profile) -> Option<String> {
    serde_json::to_value(profile).ok()?.as_str().map(str::to_string)
}

/// An error with its causes: wreq's own text often stops at "error sending request".
fn chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

/// How the upstream client resolves names: by the `dns` rules first ([`crate::spoof`]),
/// then the system's resolver. For clients that came over the network (`no_local`), a
/// name with an address on loopback, link-local or unspecified is not resolved at all —
/// whether the system or a rule says it is there.
struct Names {
    resolver: Arc<crate::spoof::Resolver>,
    no_local: bool,
}

impl wreq::dns::Resolve for Names {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        let (resolver, no_local) = (self.resolver.clone(), self.no_local);
        Box::pin(async move {
            let addrs = resolver.lookup(name.as_str(), 0).await?.addrs;
            if no_local && addrs.iter().any(|addr| crate::tls::is_local_target(addr.ip())) {
                return Err(io::Error::other(crate::tls::local_target_refusal(name.as_str())).into());
            }
            Ok(Box::new(addrs.into_iter()) as wreq::dns::Addrs)
        })
    }
}

/// How the client of an identity is made.
enum Make {
    Plain,
    Profile(Profile),
    Mirror(Box<Mirror>),
}

/// How names resolve in a client: whether those with local addresses are refused, the
/// address a client chose for a name, and the `dns` rules it was made under (their
/// generation: a client made under other rules has connections to where those led); and
/// the client certificate it offers, by its place among them.
type Resolving = (bool, Option<(String, SocketAddr)>, u64, Option<usize>);

/// The identity the requests of one client connection go to sites with.
pub struct ClientIdentity {
    /// `mirrored`, `nearest`, `profile` or `plain`.
    kind: &'static str,
    profile: Option<String>,
    /// Why it is not the mirror; empty when it is.
    why: String,
    /// As an exchange records it: `mirrored`, `nearest:chrome_149`, `profile:chrome_149`, `plain`.
    label: String,
    /// Equal for identities that may share a client, and for those only: profiles and the
    /// plain client. (A mirror shares none.)
    key: String,
    make: Make,
    /// A mirror's clients: this client connection's own, one per way of resolving names (a
    /// connection has one or two). They go when the last holder of this identity does:
    /// the client connection, and each of its requests until its response has ended.
    own: Mutex<Vec<(Resolving, wreq::Client)>>,
    /// For a mirror whose hello names a site: what requests to any other host go out as.
    elsewhere: Option<Arc<ClientIdentity>>,
}

impl ClientIdentity {
    fn new(kind: &'static str, profile: Option<String>, why: String, make: Make) -> ClientIdentity {
        let label = match &profile {
            Some(profile) => format!("{kind}:{profile}"),
            None => kind.to_string(),
        };
        let key = match &make {
            Make::Plain => "plain".to_string(),
            Make::Profile(_) => format!("profile:{}", profile.as_deref().unwrap_or_default()),
            Make::Mirror(_) => "mirror".to_string(),
        };
        ClientIdentity { kind, profile, why, label, key, make, own: Mutex::default(), elsewhere: None }
    }

    /// What stands in for a client that is not mirrored.
    fn stand_in(built: Built) -> ClientIdentity {
        match built {
            Built::Nearest { profile, name, why } => ClientIdentity::new("nearest", Some(name), why, Make::Profile(profile)),
            Built::Plain { why } => ClientIdentity::new("plain", None, why, Make::Plain),
            // Not asked for here: a mirror is made where its rehearsal is.
            Built::Mirrored(mirror) => ClientIdentity::new("mirrored", None, String::new(), Make::Mirror(mirror)),
        }
    }

    /// What an exchange says it was sent as: `mirrored`, `nearest:chrome_149`,
    /// `profile:chrome_149` or `plain`.
    pub fn label(&self) -> &str {
        &self.label
    }

    pub(crate) fn kind(&self) -> &'static str {
        self.kind
    }

    pub(crate) fn profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    pub(crate) fn why(&self) -> &str {
        &self.why
    }

    /// Whether a TLS connection made with this identity offers HTTP/2: a mirror offers what
    /// its client did, a profile and the plain client offer it.
    pub(crate) fn offers_h2(&self) -> bool {
        self.mirror().is_none_or(|mirror| mirror.alpn.iter().any(|protocol| protocol == "h2"))
    }

    /// A mirror offers the client's ALPN list, so its requests force no HTTP version.
    fn mirror(&self) -> Option<&Mirror> {
        match &self.make {
            Make::Mirror(mirror) => Some(mirror),
            _ => None,
        }
    }

    /// The identity a request for `url` goes out with: this one, or, for a mirror whose
    /// hello names another site than the URL's host, what stands in for it there. The
    /// upstream library names the URL's host in the hello it sends, so only a request to
    /// the site the client named gets the client's hello. (Without TLS no hello is sent.)
    pub(crate) fn for_url(self: &Arc<Self>, url: &str) -> Arc<ClientIdentity> {
        let https = url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"));
        match (self.mirror().and_then(|mirror| mirror.sni.as_deref()), &self.elsewhere) {
            (Some(named), Some(elsewhere)) if https && !crate::listener::host_of(url).eq_ignore_ascii_case(named) => elsewhere.clone(),
            _ => self.clone(),
        }
    }

    /// What the record of a request for `url` must say when it did not go out as its
    /// connection's identity.
    pub(crate) fn elsewhere_note(self: &Arc<Self>, url: &str) -> Option<String> {
        let sent_as = self.for_url(url);
        (!Arc::ptr_eq(self, &sent_as)).then(|| {
            format!(
                "this request went to {}, and its connection's ClientHello names {}: the upstream library names the host a request goes to, \
                 so the site was shown {} instead of the mirror of that hello",
                crate::listener::host_of(url),
                self.mirror().and_then(|mirror| mirror.sni.as_deref()).unwrap_or_default(),
                sent_as.label
            )
        })
    }
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientIdentity({})", self.label)
    }
}

/// Which client a request goes through: the identity, whether names with local addresses
/// are refused, and the address the client chose for a name.
#[derive(PartialEq, Eq)]
struct ClientKey {
    identity: String,
    no_local_targets: bool,
    pin: Option<(String, SocketAddr)>,
    /// The generation of the `dns` rules it was made under.
    names: u64,
    /// The client certificate it offers: a client made with one is used for the hosts that
    /// certificate is for, and for no other.
    cert: Option<usize>,
}

/// The clients all requests to sites go through. They differ in identity and in how names
/// are resolved: each has connections of its own, so that one made for a client on this
/// machine is never reused for one from the network, one to an address a client chose never
/// for another address of that name, and one opened with one client's hello never for
/// another client connection.
pub struct Upstream {
    /// The clients of profiles and the plain one, the newest last. (A mirror's are with
    /// its [`ClientIdentity`].)
    clients: Mutex<VecDeque<(ClientKey, wreq::Client)>>,
    /// What rehearsals found, by hello shape and site name: `None` for "the same hello".
    rehearsed: Mutex<VecDeque<(String, Option<String>)>>,
    /// Which HTTP versions sites speak: what the probe found, and what sites chose for
    /// mirrored hellos. Shared with the side that answers clients.
    alpn: Arc<crate::tls::AlpnCache>,
    /// The roots every client trusts when extra ones were given: made once, not per client.
    roots: Option<wreq::tls::trust::CertStore>,
    /// For requests that came without an identity: the fixed profile, or no emulation.
    fixed: Arc<ClientIdentity>,
    cfg: UpstreamConfig,
    label: String,
    /// How many rehearsals are still to fail, in a test of what a failure leaves behind.
    #[cfg(test)]
    failing_rehearsals: std::sync::atomic::AtomicUsize,
    /// The plain QUIC client of `--h3-upstream quic`, and the identity it is.
    quic: QuicClient,
    plain_quic: Arc<ClientIdentity>,
    /// The `dns` rules: how every name a request goes to is resolved, by this side and
    /// by every other path of the proxy ([`crate::spoof`]).
    resolver: Arc<crate::spoof::Resolver>,
    /// The client certificates (`--client-cert`), loaded once.
    certs: Vec<Loaded>,
}

fn find_profile(name: &str) -> Result<Profile, UpstreamError> {
    Profile::VARIANTS
        .iter()
        .copied()
        .find(|p| profile_name(*p).as_deref() == Some(name))
        .ok_or_else(|| UpstreamError::UnknownProfile { given: name.to_string(), valid: profile_names() })
}

impl Upstream {
    pub fn new(cfg: &UpstreamConfig) -> Result<Upstream, UpstreamError> {
        let (fixed, label) = match &cfg.identity {
            Identity::Mirror => (ClientIdentity::new("plain", None, "the request came on a connection without a ClientHello".into(), Make::Plain), "mirror".to_string()),
            Identity::Profile(name) => (
                ClientIdentity::new("profile", Some(name.clone()), "a fixed profile was asked for".into(), Make::Profile(find_profile(name)?)),
                format!("profile:{name}"),
            ),
            Identity::Plain => (ClientIdentity::new("plain", None, "no emulation was asked for".into(), Make::Plain), "plain".to_string()),
        };
        let roots = match &cfg.extra_roots_pem {
            Some(pem) => Some(
                wreq::tls::trust::CertStore::builder()
                    .add_der_certs(webpki_root_certs::TLS_SERVER_ROOT_CERTS)
                    .add_stack_pem_certs(pem.as_bytes())
                    .build()
                    .map_err(|e| UpstreamError::Config(chain(&e)))?,
            ),
            None => None,
        };
        let certs = cfg.client_certs.iter().map(load).collect::<Result<Vec<_>, _>>()?;
        // What is learned of sites is learned under the `dns` rules of this resolver.
        let resolver: Arc<crate::spoof::Resolver> = Arc::default();
        let upstream = Upstream {
            certs,
            clients: Mutex::new(VecDeque::new()),
            rehearsed: Mutex::new(VecDeque::new()),
            alpn: Arc::new(crate::tls::AlpnCache::new(resolver.clone())),
            roots,
            #[cfg(test)]
            failing_rehearsals: std::sync::atomic::AtomicUsize::new(0),
            fixed: Arc::new(fixed),
            quic: QuicClient::new(),
            plain_quic: Arc::new(ClientIdentity::new(
                "plain-quic",
                None,
                "--h3-upstream quic: HTTP/3 requests go to sites over QUIC by a plain client (quinn, h3, rustls), without browser emulation".into(),
                Make::Plain,
            )),
            cfg: cfg.clone(),
            resolver,
            // The proxy is named, its credentials are not: this goes into every record.
            label: match cfg.proxy.as_deref().and_then(crate::tls::via_label) {
                Some(via) => format!("{label} via {via}"),
                None => label,
            },
        };
        // What is wrong with the configuration (the proxy's URL, the extra roots) is found now.
        upstream.client(&upstream.fixed, false, None, None)?;
        Ok(upstream)
    }

    /// Which HTTP versions sites speak, as far as this run has learned it.
    pub(crate) fn alpn(&self) -> Arc<crate::tls::AlpnCache> {
        self.alpn.clone()
    }

    /// How names are resolved, by every path of the proxy: the `dns` rules, then the system.
    pub(crate) fn resolver(&self) -> &Arc<crate::spoof::Resolver> {
        &self.resolver
    }

    /// What the record of a request for `url` says of the `dns` rules, when one spoofs its
    /// host: the rule's id (when it was applied) and a note. `connect_to` is the address
    /// the client chose for the name: a rule is not applied to that, and only said when the
    /// client was told that address by the proxy's DNS (a WireGuard device).
    pub(crate) fn spoof_note(&self, url: &str, connect_to: Option<SocketAddr>) -> Option<(Option<String>, String)> {
        let host = crate::listener::host_of(url);
        let spoof = self.resolver.spoof(&host)?;
        if self.cfg.proxy.is_some() {
            return Some((None, format!("{}: not applied: the request went through the upstream proxy, which resolves {host} itself", spoof.id)));
        }
        match connect_to {
            None => Some((Some(spoof.id.clone()), spoof.note(&host))),
            Some(addr) if spoof.to == crate::spoof::Target::Addr(addr.ip()) => Some((
                Some(spoof.id.clone()),
                format!("{}: the client connected to {addr} for {host}: the address the proxy's DNS answered it with by the DNS rule {}", spoof.id, spoof.said()),
            )),
            Some(_) => None,
        }
    }

    fn build(
        cfg: &UpstreamConfig,
        roots: Option<&wreq::tls::trust::CertStore>,
        make: &Make,
        no_local_targets: bool,
        pin: Option<(&str, SocketAddr)>,
        resolver: &Arc<crate::spoof::Resolver>,
        cert: Option<&wreq::tls::trust::Identity>,
    ) -> Result<wreq::Client, UpstreamError> {
        let config = |e: wreq::Error| UpstreamError::Config(chain(&e));

        let mut builder = match make {
            Make::Plain => wreq::Client::builder(),
            // The profile's TLS and HTTP/2 settings, without its default headers.
            Make::Profile(profile) => wreq::Client::builder().emulation(Emulation::builder().profile(*profile).headers(false).build()),
            // A client that named no site is shown to sites without a name, as it came.
            Make::Mirror(mirror) => wreq::Client::builder().tls_options(mirror.tls.clone()).http2_options(mirror.h2.clone()).tls_sni(mirror.sni.is_some()),
        };
        builder = builder.redirect(wreq::redirect::Policy::none()).connect_timeout(cfg.connect_timeout);
        builder = match &cfg.proxy {
            Some(url) => builder.proxy(wreq::Proxy::all(url.as_str()).map_err(config)?),
            // Also switches off the proxy variables of the environment.
            None => builder.no_proxy(),
        };
        if let Some(store) = roots {
            builder = builder.tls_cert_store(store.clone());
        }
        // Through an upstream proxy names are resolved there; the resolver here would only
        // ever see the proxy's own name (and the `dns` rules are not applied: the record
        // says so).
        if cfg.proxy.is_none() {
            builder = builder.dns_resolver(Arc::new(Names { resolver: resolver.clone(), no_local: no_local_targets }));
        }
        // The port of an override is not used: the URL's is, and that is the tunnel's.
        if let Some((name, addr)) = pin {
            builder = builder.resolve(name.to_string(), addr);
        }
        // Sent only when a site asks for one; nothing of the ClientHello changes with it.
        if let Some(identity) = cert {
            builder = builder.tls_identity(identity.clone());
        }
        builder.build().map_err(config)
    }

    /// The client of `identity` in which names resolve as asked: with `pin`, the name is at
    /// that address and nowhere else. Made when first asked for. A mirror's is that client
    /// connection's own and kept with its identity; the others are shared by all clients
    /// of that profile: used last, forgotten last.
    fn client(&self, identity: &ClientIdentity, no_local_targets: bool, pin: Option<(&str, SocketAddr)>, cert: Option<usize>) -> Result<wreq::Client, UpstreamError> {
        let names = self.resolver.generation();
        let resolving: Resolving = (no_local_targets, pin.map(|(name, addr)| (name.to_ascii_lowercase(), addr)), names, cert);
        let offered = cert.and_then(|n| self.certs.get(n)).map(|loaded| &loaded.identity);
        if identity.mirror().is_some() {
            let mut own = identity.own.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, client)) = own.iter().find(|(r, _)| *r == resolving) {
                return Ok(client.clone());
            }
            let client = Upstream::build(&self.cfg, self.roots.as_ref(), &identity.make, no_local_targets, pin, &self.resolver, offered)?;
            // Those made under other `dns` rules are not asked again (a request still in
            // flight keeps its own).
            own.retain(|(r, _)| r.2 == names);
            own.push((resolving, client.clone()));
            return Ok(client);
        }
        let key = ClientKey { identity: identity.key.clone(), no_local_targets: resolving.0, pin: resolving.1, names, cert };
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = clients.iter().position(|(k, _)| *k == key) {
            let entry = clients.remove(at).expect("the position just found");
            let client = entry.1.clone();
            clients.push_back(entry);
            return Ok(client);
        }
        let client = Upstream::build(&self.cfg, self.roots.as_ref(), &identity.make, no_local_targets, pin, &self.resolver, offered)?;
        clients.retain(|(k, _)| k.names == names);
        if clients.len() >= MAX_CLIENTS {
            clients.pop_front();
        }
        clients.push_back((key, client.clone()));
        Ok(client)
    }

    /// The client for a request, or why the request is not sent at all.
    fn client_for(&self, req: &UpstreamRequest, identity: &ClientIdentity) -> Result<wreq::Client, UpstreamError> {
        let host = crate::listener::host_of(&req.url);
        // The client's own choice of address. An upstream proxy resolves names itself: the
        // choice cannot be passed on, and the caller is told by `remote_addr`.
        let pin = req.connect_to.filter(|_| self.cfg.proxy.is_none() && host.parse::<std::net::IpAddr>().is_err());
        if !req.allow_local {
            // What can be told without a resolver is told here; a literal address never
            // reaches one, and a chosen address is not resolved at all.
            let local = match pin {
                Some(addr) => crate::tls::is_local_target(addr.ip()),
                None => crate::tls::is_localhost_name(&host) || host.parse::<std::net::IpAddr>().is_ok_and(crate::tls::is_local_target),
            };
            if local {
                return Err(UpstreamError::LocalTarget(crate::tls::local_target_refusal(&host)));
            }
        }
        // A client certificate goes only where TLS goes, and only to the hosts it is for.
        let https = req.url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"));
        let cert = self.cert_for(&host).filter(|_| https);
        match pin {
            Some(addr) => self.client(identity, false, Some((&host, addr)), cert),
            None => self.client(identity, !req.allow_local, None, cert),
        }
    }

    /// The client certificates, as the record calls them, each with its pattern.
    pub fn client_certs(&self) -> Vec<(String, String)> {
        self.certs.iter().map(|loaded| (loaded.given.pattern.clone(), loaded.said.clone())).collect()
    }

    /// The client certificate offered to `host`, by its place: the first whose pattern
    /// names it.
    pub(crate) fn cert_for(&self, host: &str) -> Option<usize> {
        self.certs.iter().position(|loaded| loaded.given.names(host))
    }

    /// What the record of a request to `host` says of the client certificate it was offered.
    fn cert_note(&self, n: usize, host: &str) -> String {
        let loaded = &self.certs[n];
        format!(
            "client certificate {}, for hosts matching {} (--client-cert), was offered on this request's TLS connection to {host}: the site gets it when it asks for one",
            loaded.said, loaded.given.pattern
        )
    }

    /// What the record says of a request to `host` that went out by another client than the
    /// upstream one (an upgrade, the plain QUIC client), when a client certificate is for
    /// that host: that it was not offered, and why.
    pub(crate) fn cert_not_offered(&self, host: &str, by: &str) -> Option<String> {
        let loaded = &self.certs[self.cert_for(host)?];
        Some(format!("client certificate {}, for hosts matching {} (--client-cert), was not offered: {by} offers none", loaded.said, loaded.given.pattern))
    }

    /// Which identity requests get and which way they go, as a session records it:
    /// `mirror`, `profile:chrome_149` or `plain`, and ` via http://proxy:3128` after it with
    /// an upstream proxy (without the credentials its URL may carry). What a client
    /// connection really got is on its record and on each of its exchanges.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// One ClientHello as the mirror's client sends it, caught on loopback: to a site named
    /// `name`, or, with `None`, as a client that was told to name no site sends it to a
    /// site that has a name (the client is built as [`Upstream::build`] builds the mirror).
    async fn rehearse(tls: &wreq::tls::TlsOptions, name: Option<&str>, cert: Option<&wreq::tls::trust::Identity>) -> Result<geist_fingerprint::ClientHello, String> {
        use tokio::io::AsyncReadExt;
        let failed = |what: &str, e: &dyn fmt::Display| format!("the rehearsal failed ({what}: {e})");
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.map_err(|e| failed("listen", &e))?;
        let addr = listener.local_addr().map_err(|e| failed("listen", &e))?;
        // Without a name of the client's, any name: that none is sent is what is rehearsed.
        let host = name.unwrap_or("a-site-with-a-name.invalid");
        let mut builder = wreq::Client::builder()
            .tls_options(tls.clone())
            .tls_sni(name.is_some())
            .resolve(host.to_string(), addr)
            .no_proxy()
            .redirect(wreq::redirect::Policy::none())
            .connect_timeout(REHEARSAL_TIMEOUT);
        // With the client certificate the mirror would carry, as the client is built.
        if let Some(identity) = cert {
            builder = builder.tls_identity(identity.clone());
        }
        let client = builder.build().map_err(|e| failed("the options were refused", &chain(&e)))?;
        // No version is forced, as for the requests the mirror then carries.
        let request = client.get(format!("https://{host}:{}/", addr.port())).send();
        let hello = async {
            let (mut tcp, _) = listener.accept().await.map_err(|e| failed("accept", &e))?;
            let mut seen = Vec::new();
            loop {
                match geist_fingerprint::client_hello(&seen) {
                    geist_fingerprint::Hello::Complete(hello) => return Ok(hello),
                    geist_fingerprint::Hello::Invalid(why) => return Err(failed("the hello", &why)),
                    geist_fingerprint::Hello::Incomplete => {}
                }
                if tcp.read_buf(&mut seen).await.map_err(|e| failed("read", &e))? == 0 {
                    return Err(failed("read", &"the connection closed before the hello was whole"));
                }
            }
        };
        // The request never gets an answer; it is only there to make the hello.
        let driven = async {
            let error = request.await.err().map(|e| chain(&e)).unwrap_or_default();
            // Whatever it failed with, the hello may be on its way: the other side decides,
            // unless nothing was sent at all.
            tokio::time::sleep(Duration::from_millis(200)).await;
            failed("no hello was sent", &error)
        };
        tokio::pin!(hello, driven);
        match tokio::time::timeout(REHEARSAL_TIMEOUT, async {
            tokio::select! {
                biased;
                hello = &mut hello => hello,
                why = &mut driven => Err(why),
            }
        })
        .await
        {
            Ok(hello) => hello,
            Err(_) => Err(failed("timeout", &"no hello arrived")),
        }
    }

    /// Whether a mirror really sends the client's hello: `None` when it does, else what
    /// differs. Found out by rehearsal, once per hello shape and site name; a rehearsal
    /// that could not be held is held again the next time.
    async fn mirror_differs(&self, mirror: &Mirror, hello: &geist_fingerprint::ClientHello, cert: Option<usize>) -> Option<String> {
        let key = match cert {
            Some(n) => format!("{}+cert{n}", mirror::rehearsal_key(hello)),
            None => mirror::rehearsal_key(hello),
        };
        {
            let mut rehearsed = self.rehearsed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(at) = rehearsed.iter().position(|(k, _)| *k == key) {
                let entry = rehearsed.remove(at).expect("the position just found");
                let found = entry.1.clone();
                rehearsed.push_back(entry);
                return found;
            }
        }
        #[cfg(test)]
        let failing = self.failing_rehearsals.try_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |n| n.checked_sub(1)).is_ok();
        #[cfg(not(test))]
        let failing = false;
        let rehearsed = match failing {
            true => Err("the rehearsal failed (listen: a test made it fail)".to_string()),
            false => Upstream::rehearse(&mirror.tls, mirror.sni.as_deref(), cert.and_then(|n| self.certs.get(n)).map(|loaded| &loaded.identity)).await,
        };
        let found = match rehearsed {
            Ok(ours) => mirror::difference(hello, &ours),
            // Not held, so nothing found: this client is not called mirrored, and nothing
            // is kept for the next one like it (no port just now, a slow moment).
            Err(why) => return Some(why),
        };
        let mut rehearsed = self.rehearsed.lock().unwrap_or_else(|e| e.into_inner());
        if rehearsed.len() >= MAX_REHEARSED {
            rehearsed.pop_front();
        }
        rehearsed.push_back((key, found.clone()));
        found
    }

    /// The identity for the requests of one client connection. `facts` is what the client
    /// showed (`None`: no ClientHello), `first_stream` the id of an HTTP/2 client's first
    /// stream, `user_agent` its first request's, `host` the host its requests go to (the
    /// first one's, on HTTP/2). With a fixed profile or without emulation it is the same
    /// for every client.
    ///
    /// A mirror is a new identity each time, with clients of its own: no two client
    /// connections share one.
    pub(crate) async fn identity_for(&self, facts: Option<&ClientFacts>, first_stream: Option<u32>, user_agent: Option<&str>, host: &str) -> Arc<ClientIdentity> {
        let (Identity::Mirror, Some(facts)) = (&self.cfg.identity, facts) else { return self.fixed.clone() };
        self.mirror_of(facts, first_stream, user_agent, host).await
    }

    /// The mirror of the client that showed `facts`, for requests to `host`, or what stands
    /// in for it — whatever identity this proxy runs with: [`Self::identity_for`] when it
    /// mirrors, and a request the proxy makes itself that asks for the mirror of a
    /// connection on record (`replay.rs`). Rehearsed like any other, and labelled by what
    /// the rehearsal found.
    pub(crate) async fn mirror_of(&self, facts: &ClientFacts, first_stream: Option<u32>, user_agent: Option<&str>, host: &str) -> Arc<ClientIdentity> {
        // A mirror for a host a client certificate is for must carry it: rehearsed with it
        // too, once the mirror is known to hold without it.
        let cert = self.cert_for(host);
        let built = match mirror::build(facts, first_stream, user_agent) {
            Built::Mirrored(candidate) => {
                let found = match (self.mirror_differs(&candidate, &facts.hello, None).await, cert) {
                    (None, Some(n)) => self.mirror_differs(&candidate, &facts.hello, Some(n)).await.map(|why| {
                        format!(
                            "the mirror was not seen to carry the client certificate {} for {host} with the client's hello ({why}): the nearest profile of the client's family carries it instead",
                            self.certs[n].said
                        )
                    }),
                    (found, _) => found,
                };
                match found {
                    None => Built::Mirrored(candidate),
                    Some(why) => mirror::nearest(&facts.hello, user_agent, why),
                }
            }
            other => other,
        };
        let Built::Mirrored(mirror) = built else { return Arc::new(ClientIdentity::stand_in(built)) };
        let Some(named) = mirror.sni.clone() else {
            // No name in the hello, none in the mirror's: the same hello to whatever host.
            return Arc::new(ClientIdentity::new("mirrored", None, String::new(), Make::Mirror(mirror)));
        };
        // The mirror was rehearsed with the name in the client's hello, and is that hello
        // only where the upstream library sends that name: in requests to that host.
        let other_host = |host: &str| {
            format!(
                "the client's ClientHello names {named} and its request goes to {host}: the upstream library names the host a request \
                 goes to, so the hello the site sees would differ from the client's in server_name"
            )
        };
        if !host.eq_ignore_ascii_case(&named) {
            return Arc::new(ClientIdentity::stand_in(mirror::nearest(&facts.hello, user_agent, other_host(host))));
        }
        let elsewhere = ClientIdentity::stand_in(mirror::nearest(&facts.hello, user_agent, other_host("another host")));
        let mut identity = ClientIdentity::new("mirrored", None, String::new(), Make::Mirror(mirror));
        identity.elsewhere = Some(Arc::new(elsewhere));
        Arc::new(identity)
    }

    /// Whether this proxy shows sites each client's own identity (and not one for all).
    pub(crate) fn mirrors(&self) -> bool {
        self.cfg.identity == Identity::Mirror
    }

    /// What a request that came on no client connection goes out as: the fixed profile, or
    /// no emulation when there is none.
    pub(crate) fn fixed(&self) -> Arc<ClientIdentity> {
        self.fixed.clone()
    }

    /// One profile by name, or no emulation (`None`), for a request that asks for it itself
    /// (`replay.rs`). Its clients are the ones every request of that profile shares.
    pub(crate) fn identity_named(&self, profile: Option<&str>, why: &str) -> Result<Arc<ClientIdentity>, UpstreamError> {
        Ok(Arc::new(match profile {
            Some(name) => ClientIdentity::new("profile", Some(name.to_string()), why.to_string(), Make::Profile(find_profile(name)?)),
            None => ClientIdentity::new("plain", None, why.to_string(), Make::Plain),
        }))
    }

    /// The nearest profile of the family of the client that sent `hello`, or no emulation
    /// when it is of no family: for a client whose hello is not to be shown to the site it
    /// goes to. `why` says why.
    pub(crate) fn nearest_for(&self, hello: &geist_fingerprint::ClientHello, user_agent: Option<&str>, why: String) -> Arc<ClientIdentity> {
        Arc::new(ClientIdentity::stand_in(mirror::nearest(hello, user_agent, why)))
    }

    /// What stands in for a client of which no ClientHello is to be had any more (its
    /// connection's record is gone): the nearest profile its User-Agent names a family
    /// for, no emulation when it names none. `why` says what became of the hello.
    pub(crate) fn identity_by_user_agent(&self, user_agent: Option<&str>, why: String) -> Arc<ClientIdentity> {
        Arc::new(ClientIdentity::stand_in(mirror::nearest_by_user_agent(user_agent, why)))
    }

    /// Sends the request and returns once the response head is there; the body follows as
    /// a stream.
    pub async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        self.send_as(req, false).await
    }

    /// [`Self::send`] for a request behind which no client speaks one HTTP version (one the
    /// proxy makes itself, `replay.rs`): no version is forced and none is expected, the site
    /// chooses among what the identity offers and [`UpstreamResponse::version`] says what
    /// it chose. `req.version` only decides how `te` is treated.
    pub(crate) async fn send_any_version(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        self.send_as(req, true).await
    }

    async fn send_as(&self, req: UpstreamRequest, any_version: bool) -> Result<UpstreamResponse, UpstreamError> {
        let method = wreq::Method::from_bytes(req.method.as_bytes())
            .map_err(|_| UpstreamError::Request(format!("invalid method {:?}", req.method)))?;
        // The identity this request goes out with: its connection's, or what stands in for
        // a mirror whose hello names another site than this request is for.
        let identity = req.identity.as_ref().unwrap_or(&self.fixed).for_url(&req.url);
        // A mirror's TLS connections offer the client's ALPN list: the site chooses, and
        // what it chose is checked below. (Without TLS there is no ALPN to keep.)
        let unforced = identity.mirror().filter(|_| req.url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:")));
        // The site as the side that answers clients knows it: by name, port and, where the
        // client chose one, address.
        let site = unforced.and_then(|mirror| {
            let (host, port) = crate::tls::url_target(&req.url, "https")?;
            let at = req.connect_to.map(|addr| addr.ip().to_string());
            Some((crate::tls::AlpnCache::site(&host, at.as_deref().unwrap_or(&host), port), mirror.alpn.join(","), format!("{host}:{port}")))
        });
        if let Some((site, offered, name)) = &site
            && !any_version
            && let Some(chosen) = self.alpn.chosen(site, offered).filter(|chosen| *chosen != req.version)
        {
            return Err(UpstreamError::Send(format!(
                "not sent: {name} chose {} before for a hello that offers what this client's does ({offered}), and this connection speaks {} \
                 with the proxy, which translates nothing. A connection the client opens now is answered in {}, if it offers that",
                chosen.as_str(),
                req.version.as_str(),
                chosen.as_str()
            )));
        }
        // HTTP/2 and HTTP/3 may carry the cookie in several lines, HTTP/1.1 in one: where the
        // site may take this request in HTTP/1.1 (its version is not forced, and the site is
        // not known to choose HTTP/2 for this hello), the lines leave joined.
        let may_take_h1 = req.version != HttpVersion::H1
            && (any_version || unforced.is_some())
            && site.as_ref().and_then(|(site, offered, _)| self.alpn.chosen(site, offered)) != Some(HttpVersion::H2);
        let (headers, orig, (reordered, cookies_joined)) = forwardable(&req.headers, req.version, may_take_h1)?;
        // The client certificate this request's connection offers, when one is for its host.
        let host = crate::listener::host_of(&req.url);
        let offered = self.cert_for(&host).filter(|_| req.url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"))).map(|n| self.cert_note(n, &host));
        let mut builder = self.client_for(&req, &identity)?.request(method, req.url.as_str());
        if unforced.is_none() && !any_version {
            builder = builder.version(match req.version {
                HttpVersion::H1 => wreq::Version::HTTP_11,
                // (An HTTP/3 request goes to a site over TCP in what that site chooses:
                // `send_any_version`. Were one forced here, HTTP/2 is the nearest.)
                HttpVersion::H2 | HttpVersion::H3 => wreq::Version::HTTP_2,
            });
        }
        builder = builder.default_headers(false).headers(headers).orig_headers(orig);
        if let Some(body) = req.body {
            builder = builder.body(wreq::Body::wrap_stream(body));
        }
        let res = builder.send().await.map_err(|e| {
            let mut text = chain(&e);
            // A site that refused the certificate says so in the handshake: the record says
            // which one it was.
            if let Some(offered) = &offered {
                text.push_str(&format!(" ({offered})"));
            }
            match text.find(crate::tls::LOCAL_TARGET_REFUSED) {
                Some(at) => UpstreamError::LocalTarget(text[at..].to_string()),
                None if e.is_builder() => UpstreamError::Request(text),
                None => UpstreamError::Send(text),
            }
        })?;

        let version = if res.version() == wreq::Version::HTTP_2 { HttpVersion::H2 } else { HttpVersion::H1 };
        if let Some((site, offered, name)) = &site {
            // What the site chose for this ALPN list is known from here on, whichever it
            // was: the next client connection is answered in it.
            self.alpn.chose(site, offered, version);
            if version != req.version && !any_version {
                return Err(UpstreamError::Send(format!(
                    "{name} chose {} for this client's hello (it offers {offered}) while the client speaks {} with the proxy: the request \
                     went out as {}, and its response is not passed on (the proxy translates nothing). Nothing more is sent there on \
                     connections that speak {}; a connection the client opens now is answered in {}, if it offers that. (With the \
                     ALPN probe on, the site's versions are asked for before a client's first request.)",
                    version.as_str(),
                    req.version.as_str(),
                    version.as_str(),
                    req.version.as_str(),
                    version.as_str()
                )));
            }
        }

        let trailers = Trailers::default();
        Ok(UpstreamResponse {
            remote_addr: res.remote_addr(),
            status: res.status().as_u16(),
            version,
            headers: res.headers().iter().map(|(name, value)| Header::new(name.as_str(), value.as_bytes())).collect(),
            trailers: trailers.clone(),
            body: Box::pin(Frames { response: Box::pin(res), trailers, _identity: identity }),
            reordered,
            notes: cookies_joined.into_iter().chain(offered).collect(),
            informational: Vec::new(),
        })
    }

    /// The identity of every HTTP/3 request that goes to sites over QUIC: `plain-quic`.
    pub(crate) fn plain_quic(&self) -> Arc<ClientIdentity> {
        self.plain_quic.clone()
    }

    /// Sends an HTTP/3 request to its site over QUIC, by the plain client (see the module):
    /// returns once the response head is there; the body follows as a stream. The request
    /// body goes up beside it. `req.version` and `req.identity` are not looked at.
    pub(crate) async fn send_quic(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        let method = http::Method::from_bytes(req.method.as_bytes()).map_err(|_| UpstreamError::Request(format!("invalid method {:?}", req.method)))?;
        if self.cfg.proxy.is_some() {
            return Err(UpstreamError::Config("QUIC cannot go through the upstream proxy: --h3-upstream quic and --upstream-proxy do not go together".into()));
        }
        let (host, port) = crate::tls::url_target(&req.url, "https").filter(|_| req.url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"))).ok_or_else(|| {
            UpstreamError::Request(format!("{} is not an https:// URL: only those go over QUIC", req.url))
        })?;
        if !req.allow_local && crate::tls::is_localhost_name(&host) {
            return Err(UpstreamError::LocalTarget(crate::tls::local_target_refusal(&host)));
        }
        // Where: the address the client chose, else every address of the name, as the `dns`
        // rules or the system say (tried in turn, a quarter of a second apart, the first to
        // answer taken).
        let candidates: Vec<SocketAddr> = match req.connect_to {
            Some(addr) => vec![addr],
            None => self.resolver.lookup(&host, port).await.map_err(|e| UpstreamError::Send(format!("{host}: {e}")))?.addrs,
        };
        let candidates: Vec<SocketAddr> = candidates.into_iter().filter(|addr| req.allow_local || !crate::tls::is_local_target(addr.ip())).collect();
        if candidates.is_empty() {
            return Err(match req.allow_local {
                true => UpstreamError::Send(format!("{host} has no address")),
                false => UpstreamError::LocalTarget(crate::tls::local_target_refusal(&host)),
            });
        }
        let (headers, _, (reordered, cookies_joined)) = forwardable(&req.headers, HttpVersion::H3, false)?;
        let not_offered = self.cert_not_offered(&host, "the plain QUIC client of --h3-upstream quic");
        let mut request = http::Request::builder().method(method).uri(req.url.as_str()).body(()).map_err(|e| UpstreamError::Request(e.to_string()))?;
        *request.headers_mut() = headers;
        let (mut send, addr, in_flight, beyond) = self.quic.connection(&self.cfg, &host, port, req.connect_to, &candidates).await?;
        let stream = send.send_request(request).await.map_err(|e| UpstreamError::Send(format!("{host}:{port} over QUIC: {e}")))?;
        let (mut up, mut down) = stream.split();
        // The body goes up beside the response coming down; a body that broke off resets
        // the stream, and the site knows it is not whole.
        let upload = async move {
            if let Some(mut body) = req.body {
                while let Some(piece) = futures_util::StreamExt::next(&mut body).await {
                    match piece {
                        Ok(piece) if piece.is_empty() => {}
                        Ok(piece) => {
                            if up.send_data(piece).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return up.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
                    }
                }
            }
            let _ = up.finish().await;
        };
        let uploading = tokio::spawn(upload);
        let mut informational = Vec::new();
        let head = loop {
            let head = match down.recv_response().await {
                Ok(head) => head,
                Err(e) => {
                    uploading.abort();
                    return Err(UpstreamError::Send(format!("{host}:{port} over QUIC: {e}")));
                }
            };
            if head.status().is_informational() && informational.len() < MAX_INFORMATIONAL {
                informational.push((head.status().as_u16(), header_fields(head.headers())));
                continue;
            }
            break head;
        };
        let trailers = Trailers::default();
        let slot = trailers.clone();
        // The upload is let go of with the body: a response read to its end, or dropped. Until
        // then the connection carries it, and is not let go of.
        let body = futures_util::stream::unfold(Some((down, slot, (AbortOnDrop(uploading), in_flight))), |state| async move {
            let (mut down, slot, held) = state?;
            match down.recv_data().await {
                Ok(Some(mut piece)) => {
                    let len = bytes::Buf::remaining(&piece);
                    let piece = bytes::Buf::copy_to_bytes(&mut piece, len);
                    Some((Ok(piece), Some((down, slot, held))))
                }
                Ok(None) => {
                    if let Ok(Some(fields)) = down.recv_trailers().await {
                        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(header_fields(&fields));
                    }
                    None
                }
                Err(e) => Some((Err(io::Error::other(e.to_string())), None)),
            }
        });
        Ok(UpstreamResponse {
            status: head.status().as_u16(),
            version: HttpVersion::H3,
            headers: header_fields(head.headers()),
            body: Box::pin(futures_util::StreamExt::filter(body, |piece| std::future::ready(!matches!(piece, Ok(piece) if piece.is_empty())))),
            trailers,
            reordered,
            notes: cookies_joined.into_iter().chain(beyond).chain(not_offered).collect(),
            remote_addr: Some(addr),
            informational,
        })
    }
}

/// How many informational responses before the final one are taken; a site that sends more
/// is not waited for longer.
const MAX_INFORMATIONAL: usize = 16;

/// A task that ends when this is let go of.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The fields of an `http` map, in its order, a name as often as it has values.
fn header_fields(map: &http::HeaderMap) -> Vec<Header> {
    map.iter().map(|(name, value)| Header::new(name.as_str(), value.as_bytes())).collect()
}

type QuicSendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// The plain QUIC client: endpoints (one for IPv4, one for IPv6, made when first needed),
/// and the connections to sites, reused while they live.
struct QuicClient {
    endpoints: tokio::sync::Mutex<(Option<quinn::Endpoint>, Option<quinn::Endpoint>)>,
    config: std::sync::OnceLock<Result<quinn::ClientConfig, String>>,
    /// By site name, port and the address the client chose (if it did); the one used last
    /// last.
    connections: Mutex<VecDeque<SiteConnection>>,
}

/// A QUIC connection to a site, and how many responses it carries now.
struct SiteConnection {
    key: QuicKey,
    conn: quinn::Connection,
    send: QuicSendRequest,
    carrying: Arc<std::sync::atomic::AtomicUsize>,
}

/// One response a site connection carries, from the request until its body is read or let
/// go of.
pub(crate) struct InFlight(Arc<std::sync::atomic::AtomicUsize>);

impl InFlight {
    fn on(site: &SiteConnection) -> InFlight {
        site.carrying.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        InFlight(site.carrying.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl SiteConnection {
    fn idle(&self) -> bool {
        self.carrying.load(std::sync::atomic::Ordering::SeqCst) == 0
    }
}

type QuicKey = (String, u16, Option<SocketAddr>);

impl QuicClient {
    fn new() -> QuicClient {
        QuicClient { endpoints: tokio::sync::Mutex::new((None, None)), config: std::sync::OnceLock::new(), connections: Mutex::new(VecDeque::new()) }
    }

    /// TLS 1.3 with the roots wreq trusts and the extra ones, `h3`, no early data.
    fn config(&self, cfg: &UpstreamConfig) -> Result<quinn::ClientConfig, UpstreamError> {
        let made = self.config.get_or_init(|| {
            use rustls::pki_types::pem::PemObject;
            let mut roots = rustls::RootCertStore::empty();
            for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                let _ = roots.add(cert.clone());
            }
            if let Some(pem) = &cfg.extra_roots_pem {
                for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    roots.add(cert.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                }
            }
            let mut tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
            let mut config = quinn::ClientConfig::new(Arc::new(crypto));
            let mut transport = quinn::TransportConfig::default();
            transport.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(30_000))));
            config.transport_config(Arc::new(transport));
            Ok(config)
        });
        made.clone().map_err(UpstreamError::Config)
    }

    async fn endpoint(&self, v6: bool) -> Result<quinn::Endpoint, UpstreamError> {
        let mut endpoints = self.endpoints.lock().await;
        let slot = if v6 { &mut endpoints.1 } else { &mut endpoints.0 };
        if let Some(endpoint) = slot {
            return Ok(endpoint.clone());
        }
        let bind: SocketAddr = if v6 { "[::]:0".parse().expect("an address") } else { "0.0.0.0:0".parse().expect("an address") };
        let endpoint = quinn::Endpoint::client(bind).map_err(|e| UpstreamError::Config(format!("the QUIC client's socket: {e}")))?;
        *slot = Some(endpoint.clone());
        Ok(endpoint)
    }

    /// Room for one more connection: the one unused longest that carries no response is let
    /// go of when [`MAX_CLIENTS`] are open. When every one carries a response, none is: then
    /// what is said of the one more (beyond [`MAX_CLIENTS`]), or why there is no room (at
    /// [`MAX_QUIC_CONNECTIONS`]).
    fn make_room(connections: &mut VecDeque<SiteConnection>) -> Result<Option<String>, UpstreamError> {
        if connections.len() < MAX_CLIENTS {
            return Ok(None);
        }
        if let Some(at) = connections.iter().position(SiteConnection::idle) {
            let idle = connections.remove(at).expect("the position just found");
            idle.conn.close(quinn::VarInt::from_u32(0x100), b"");
            return Ok(None);
        }
        if connections.len() >= MAX_QUIC_CONNECTIONS {
            return Err(UpstreamError::Send(format!(
                "not sent: the plain QUIC client has {} connections to sites and every one carries a response (it opens no more than {MAX_QUIC_CONNECTIONS})",
                connections.len()
            )));
        }
        Ok(Some(format!(
            "the plain QUIC client keeps at most {MAX_CLIENTS} connections to sites while it can let one go, and each of the {} it has carries a response: \
             this request's connection was opened beside them (no more than {MAX_QUIC_CONNECTIONS} are)",
            connections.len()
        )))
    }

    /// A connection to `name` at one of `candidates`: one that lives, or a new one. Returns
    /// where it leads, what holds it open while its response comes, and what the exchange
    /// must say of it (one beyond the usual number).
    async fn connection(&self, cfg: &UpstreamConfig, name: &str, port: u16, chosen: Option<SocketAddr>, candidates: &[SocketAddr]) -> Result<(QuicSendRequest, SocketAddr, InFlight, Option<String>), UpstreamError> {
        let key = (name.to_ascii_lowercase(), port, chosen);
        {
            let mut connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            connections.retain(|site| site.conn.close_reason().is_none());
            if let Some(at) = connections.iter().position(|site| site.key == key && candidates.contains(&site.conn.remote_address())) {
                let entry = connections.remove(at).expect("the position just found");
                let found = (entry.send.clone(), entry.conn.remote_address(), InFlight::on(&entry));
                connections.push_back(entry);
                return Ok((found.0, found.1, found.2, None));
            }
            // Not one handshake for a connection there is no room for.
            if connections.len() >= MAX_QUIC_CONNECTIONS && !connections.iter().any(SiteConnection::idle) {
                return Err(Self::make_room(&mut connections).expect_err("full, and nothing idle"));
            }
        }
        let config = self.config(cfg)?;
        let failed = |e: &dyn fmt::Display| UpstreamError::Send(format!("{name}:{port} over QUIC: {e}"));
        // The addresses in turn, each a quarter of a second after the one before unless that
        // one has failed already; the first handshake through wins (RFC 8305, roughly).
        let mut attempts = futures_util::stream::FuturesUnordered::new();
        let mut waiting = candidates.iter().copied();
        let mut last = None;
        let deadline = tokio::time::sleep(cfg.connect_timeout);
        tokio::pin!(deadline);
        let mut next = tokio::time::Instant::now();
        let conn = loop {
            let more = waiting.len() > 0;
            if !more && attempts.is_empty() {
                return Err(failed(&last.unwrap_or_else(|| "no address answered".to_string())));
            }
            tokio::select! {
                () = &mut deadline => return Err(failed(&"no QUIC handshake in time")),
                () = tokio::time::sleep_until(next), if more => {
                    let addr = waiting.next().expect("there is one more");
                    let (endpoint, config) = (self.endpoint(addr.is_ipv6()).await?, config.clone());
                    attempts.push(async move { endpoint.connect_with(config, addr, name).map_err(|e| format!("{addr}: {e}"))?.await.map_err(|e| format!("{addr}: {e}")) });
                    next = tokio::time::Instant::now() + std::time::Duration::from_millis(250);
                }
                Some(attempt) = futures_util::StreamExt::next(&mut attempts), if !attempts.is_empty() => match attempt {
                    Ok(conn) => break conn,
                    Err(why) => {
                        last = Some(why);
                        next = tokio::time::Instant::now();
                    }
                },
            }
        };
        drop(attempts);
        let addr = conn.remote_address();
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await.map_err(|e| failed(&e))?;
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let mut connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        connections.retain(|site| site.conn.close_reason().is_none());
        let beyond = match Self::make_room(&mut connections) {
            Ok(beyond) => beyond,
            Err(e) => {
                conn.close(quinn::VarInt::from_u32(0x100), b"");
                return Err(e);
            }
        };
        let site = SiteConnection { key, conn, send: send.clone(), carrying: Arc::default() };
        let in_flight = InFlight::on(&site);
        connections.push_back(site);
        Ok((send, addr, in_flight, beyond))
    }
}

/// Whether a header stays on the hop between the client and the proxy: one of the fixed
/// hop-by-hop names, or one the client named in `Connection`. On HTTP/2 `te: trailers` is
/// not one of them: it is the one connection-level field HTTP/2 kept, and gRPC needs it.
fn stays_on_the_hop(h: &Header, all: &[Header], version: HttpVersion) -> bool {
    if h.name.eq_ignore_ascii_case("te") && version != HttpVersion::H1 {
        return !h.value.trim_ascii().eq_ignore_ascii_case(b"trailers");
    }
    HOP_BY_HOP.iter().any(|hop| h.name.eq_ignore_ascii_case(hop)) || crate::listener::has_token(all, "connection", &h.name)
}

/// The note for an exchange whose request had headers that were not forwarded, naming
/// them as the client spelled them; `None` when all went on.
pub fn not_forwarded_note(headers: &[Header], version: HttpVersion) -> Option<String> {
    let mut names: Vec<&str> = Vec::new();
    for h in headers.iter().filter(|h| !h.name.starts_with(':') && stays_on_the_hop(h, headers, version)) {
        if !names.iter().any(|seen| seen.eq_ignore_ascii_case(&h.name)) {
            names.push(&h.name);
        }
    }
    (!names.is_empty()).then(|| {
        format!(
            "not forwarded to the site: {} (hop-by-hop: they concern the connection between the client and the proxy, \
             or the client named them in Connection)",
            names.join(", ")
        )
    })
}

/// The client's headers as `wreq` takes them: the values by name, the order and spelling of
/// the names beside them, and what of the client's head that pair cannot express (the
/// order) and what was changed on purpose (the cookie lines). With `join_cookies`, several
/// `cookie` lines leave as one, where the first was, their values joined with "; " (for a
/// site that may take the request in HTTP/1.1).
type HeadNotes = (Option<String>, Option<String>);
fn forwardable(headers: &[Header], version: HttpVersion, join_cookies: bool) -> Result<(HeaderMap, OrigHeaderMap, HeadNotes), UpstreamError> {
    let kept: Vec<&Header> = headers.iter().filter(|h| !h.name.starts_with(':') && !stays_on_the_hop(h, headers, version)).collect();
    let is_cookie = |h: &Header| h.name.eq_ignore_ascii_case("cookie");
    let cookies = kept.iter().filter(|h| is_cookie(h)).count();
    let joined: Option<Header> = (join_cookies && cookies > 1).then(|| {
        let first = kept.iter().find(|h| is_cookie(h)).expect("there are cookie lines");
        Header::new(&first.name, &kept.iter().filter(|h| is_cookie(h)).map(|h| &h.value[..]).collect::<Vec<_>>().join(&b"; "[..]))
    });
    // The joined line where the first cookie line was, and no other.
    let kept: Vec<&Header> = match &joined {
        Some(joined) => {
            let mut seen = false;
            kept.into_iter()
                .filter_map(|h| match is_cookie(h) {
                    false => Some(h),
                    true if !seen => {
                        seen = true;
                        Some(joined)
                    }
                    true => None,
                })
                .collect()
        }
        None => kept,
    };

    let mut map = HeaderMap::with_capacity(kept.len());
    let mut orig = OrigHeaderMap::with_capacity(kept.len());
    let mut moved: Vec<&str> = Vec::new();
    for (i, h) in kept.iter().enumerate() {
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|_| UpstreamError::Request(format!("invalid header name {:?}", h.name)))?;
        let value = HeaderValue::from_bytes(&h.value)
            .map_err(|_| UpstreamError::Request(format!("invalid value for header {:?}", h.name)))?;
        match kept[..i].iter().rposition(|earlier| earlier.name.eq_ignore_ascii_case(&h.name)) {
            None => {
                orig.insert(h.name.clone());
            }
            // A further line of a name: it leaves right after the first, spelled like it.
            Some(earlier) => {
                let first = kept.iter().find(|k| k.name.eq_ignore_ascii_case(&h.name)).map_or(h.name.as_str(), |k| &k.name);
                if (earlier + 1 != i || first != h.name) && !moved.contains(&first) {
                    moved.push(first);
                }
            }
        }
        map.append(name, value);
    }

    let reordered = (!moved.is_empty()).then(|| {
        format!(
            "upstream header order differs: the lines of {} were sent together, each spelled like the first \
             (the client sent them apart or spelled differently; the upstream client keys headers by name)",
            moved.join(", ")
        )
    });
    let cookies_joined = joined.is_some().then(|| {
        format!(
            "the request's {cookies} cookie lines were joined into one with \"; \" where the first was: the site may take it in HTTP/1.1, \
             where a request carries one Cookie field (RFC 9113 8.2.3, RFC 9114 4.2.1); the record keeps the lines as they came"
        )
    });
    Ok((map, orig, (reordered, cookies_joined)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
        pairs.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect()
    }

    #[test]
    fn forwardable_keeps_order_spelling_and_every_value() {
        let (map, orig, reordered) =
            forwardable(&headers(&[(":method", "GET"), ("X-b", "2"), ("Connection", "close"), ("aCCept", "*/*"), ("X-b", "3")]), HttpVersion::H1, false)
                .unwrap();
        let spelled: Vec<String> = orig.iter().map(|(_, case)| String::from_utf8_lossy(case.as_ref()).into_owned()).collect();
        assert_eq!(spelled, ["X-b", "aCCept"]);
        assert_eq!(map.get_all("x-b").iter().collect::<Vec<_>>(), ["2", "3"]);
        assert_eq!(map.len(), 3);
        assert!(reordered.0.unwrap().contains("X-b"));
    }

    #[test]
    fn a_client_certificate_is_given_as_pattern_cert_and_key_and_names_its_hosts() {
        let given = ClientCert::parse("*.Shop.Test=certs/client.pem,certs/client-key.pem").unwrap();
        assert_eq!(given, ClientCert { pattern: "*.shop.test".into(), cert: "certs/client.pem".into(), key: "certs/client-key.pem".into() });
        assert!(given.names("api.shop.test") && given.names("a.b.shop.test") && given.names("API.SHOP.TEST."));
        assert!(!given.names("shop.test") && !given.names("notshop.test") && !given.names("shop.test.evil"));
        let exact = ClientCert::parse("bank.test=c.pem,k.pem").unwrap();
        assert!(exact.names("bank.test") && !exact.names("www.bank.test"));
        for bad in ["bank.test", "bank.test=c.pem", "=c.pem,k.pem", "*=c.pem,k.pem", "https://bank.test=c.pem,k.pem", "bank.test=,k.pem", "bank.test=c.pem,"] {
            assert!(ClientCert::parse(bad).is_err(), "{bad:?} was taken");
        }
    }

    #[test]
    fn a_header_that_cannot_be_sent_is_an_error() {
        assert!(matches!(forwardable(&headers(&[("bad name", "1")]), HttpVersion::H1, false), Err(UpstreamError::Request(_))));
        assert!(matches!(forwardable(&[Header::new("X", b"a\nb")], HttpVersion::H1, false), Err(UpstreamError::Request(_))));
    }

    /// The guard for names: the client for clients from the network does not resolve a
    /// name that has a local address, so nothing is connected to. (`localhost` is refused
    /// by its spelling before this in `client_for`; here the resolver is asked directly.)
    #[tokio::test]
    async fn the_guarded_client_resolves_no_name_with_a_local_address() {
        let client = Upstream::build(&UpstreamConfig::default(), None, &Make::Plain, true, None, &Arc::default(), None).unwrap();
        // Port 9 (discard): nothing listens there, and nothing may be tried.
        let error = client.get("http://localhost:9/").send().await.err().expect("a request to localhost was sent");
        let text = chain(&error);
        assert!(text.contains(crate::tls::LOCAL_TARGET_REFUSED), "{text}");
    }

    /// One client per identity and way of resolving, and never more than the bound: the
    /// one unused longest goes.
    #[test]
    fn clients_are_kept_per_identity_and_the_one_unused_longest_is_let_go() {
        let upstream = Upstream::new(&UpstreamConfig::default()).unwrap();
        let held = |upstream: &Upstream| upstream.clients.lock().unwrap().iter().map(|(key, _)| key.pin.as_ref().map(|(name, _)| name.clone())).collect::<Vec<_>>();
        // The one made at the start, for requests without an identity.
        assert_eq!(held(&upstream), [None]);
        let addr: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let fixed = upstream.fixed.clone();
        for i in 0..MAX_CLIENTS - 1 {
            upstream.client(&fixed, false, Some((&format!("site{i}.test"), addr)), None).unwrap();
        }
        assert_eq!(held(&upstream).len(), MAX_CLIENTS);
        // Asked for again, nothing is made; used again, the first is the newest.
        upstream.client(&fixed, false, None, None).unwrap();
        assert_eq!(held(&upstream).len(), MAX_CLIENTS);
        assert_eq!(held(&upstream).last(), Some(&None));
        // One more: the one unused longest goes, which is now `site0`.
        upstream.client(&fixed, false, Some(("one-more.test", addr)), None).unwrap();
        let now = held(&upstream);
        assert_eq!(now.len(), MAX_CLIENTS);
        assert!(!now.contains(&Some("site0.test".to_string())) && now.contains(&None) && now.contains(&Some("site1.test".to_string())));
        // Another identity is another client, also for the same name and address.
        let other = ClientIdentity::new("profile", Some("chrome_149".into()), String::new(), Make::Profile(find_profile("chrome_149").unwrap()));
        upstream.client(&other, false, Some(("one-more.test", addr)), None).unwrap();
        let keys: Vec<String> = upstream.clients.lock().unwrap().iter().filter(|(key, _)| key.pin.as_ref().is_some_and(|(name, _)| name == "one-more.test")).map(|(key, _)| key.identity.clone()).collect();
        assert_eq!(keys, ["plain", "profile:chrome_149"]);
    }

    /// A rehearsal is one hello on loopback, named as the site is, and nothing else.
    #[tokio::test]
    async fn a_rehearsal_yields_the_hello_the_options_make() {
        let profile = Emulation::builder().profile(find_profile("chrome_149").unwrap()).build();
        let tls = wreq::IntoEmulation::into_emulation(profile).tls_options.expect("the profile has TLS options");
        let named = Upstream::rehearse(&tls, Some("a-site.example"), None).await.unwrap();
        assert_eq!(named.sni().as_deref(), Some("a-site.example"));
        assert_eq!(named.alpn(), ["h2", "http/1.1"]);
        assert!(named.alps().is_some());
        // A site known by its address has no name to send.
        assert_eq!(Upstream::rehearse(&tls, None, None).await.unwrap().sni(), None);
    }

    /// What a real Chrome shows of itself to a site named `name`: the hello the profile's
    /// options make, caught on loopback.
    async fn chrome_facts(name: Option<&str>) -> ClientFacts {
        let profile = Emulation::builder().profile(find_profile("chrome_149").unwrap()).build();
        let tls = wreq::IntoEmulation::into_emulation(profile).tls_options.expect("the profile has TLS options");
        ClientFacts { hello: Upstream::rehearse(&tls, name, None).await.unwrap(), h2: None }
    }

    /// A rehearsal that could not be held (no port, a timeout) says nothing about the
    /// hello: the client is not mirrored this once, and the next one like it is rehearsed.
    #[tokio::test]
    async fn a_rehearsal_that_failed_is_not_remembered_as_a_difference() {
        let upstream = Upstream::new(&UpstreamConfig::default()).unwrap();
        let facts = chrome_facts(Some("a-site.example")).await;
        upstream.failing_rehearsals.store(1, std::sync::atomic::Ordering::SeqCst);
        let unlucky = upstream.identity_for(Some(&facts), None, None, "a-site.example").await;
        assert_eq!(unlucky.kind(), "nearest");
        assert!(unlucky.why().contains("the rehearsal failed"), "{}", unlucky.why());
        let next = upstream.identity_for(Some(&facts), None, None, "a-site.example").await;
        assert_eq!((next.kind(), next.why()), ("mirrored", ""));
        // What a rehearsal did find is kept: no second one for the same hello.
        upstream.failing_rehearsals.store(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(upstream.identity_for(Some(&facts), None, None, "a-site.example").await.kind(), "mirrored");
        assert_eq!(upstream.failing_rehearsals.load(std::sync::atomic::Ordering::SeqCst), 1, "a hello already rehearsed was rehearsed again");
    }

    /// A mirror for a host a client certificate is for is rehearsed with the certificate as
    /// well. When that hello is not the client's (here its rehearsal is made to fail, once the
    /// one without the certificate has held), the request goes out as the nearest profile,
    /// which carries the certificate, and the reason says so.
    #[tokio::test]
    async fn a_mirror_that_cannot_carry_the_certificate_gives_way_to_the_nearest_profile() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "client.test");
        let (cert_path, key_path) = (tmp.path().join("cert.pem"), tmp.path().join("key.pem"));
        std::fs::write(&cert_path, params.self_signed(&key).unwrap().pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = UpstreamConfig { client_certs: vec![ClientCert { pattern: "a-site.example".into(), cert: cert_path, key: key_path }], ..UpstreamConfig::default() };
        let facts = chrome_facts(Some("a-site.example")).await;

        // As it is, the mirror carries it: the hello is the same with the certificate.
        let upstream = Upstream::new(&config).unwrap();
        assert_eq!(upstream.identity_for(Some(&facts), None, None, "a-site.example").await.label(), "mirrored");

        let upstream = Upstream::new(&config).unwrap();
        let Built::Mirrored(candidate) = mirror::build(&facts, None, None) else { panic!("Chrome's hello is mirrored") };
        assert_eq!(upstream.mirror_differs(&candidate, &facts.hello, None).await, None);
        upstream.failing_rehearsals.store(1, std::sync::atomic::Ordering::SeqCst);
        let instead = upstream.identity_for(Some(&facts), None, None, "a-site.example").await;
        assert_eq!(instead.label(), "nearest:chrome_149");
        assert!(instead.why().contains("carry the client certificate CN=client.test") && instead.why().contains("the nearest profile"), "{}", instead.why());
        // A host the certificate is not for is mirrored as ever.
        let other = chrome_facts(Some("b-site.example")).await;
        assert_eq!(upstream.identity_for(Some(&other), None, None, "b-site.example").await.label(), "mirrored");
    }

    /// The mirror is the client's hello where the upstream library sends the name the
    /// client sent: in requests to that host. Every other request says what it went out as.
    #[tokio::test]
    async fn a_request_is_called_mirrored_only_for_the_host_the_hello_names() {
        let upstream = Upstream::new(&UpstreamConfig::default()).unwrap();
        let facts = chrome_facts(Some("a-site.example")).await;
        let identity = upstream.identity_for(Some(&facts), None, Some("Mozilla/5.0 Chrome/149.0.0.0"), "a-site.example").await;
        assert_eq!(identity.label(), "mirrored");
        for same in ["https://a-site.example/x", "https://A-Site.Example:8443/", "https://user@a-site.example"] {
            assert_eq!(identity.for_url(same).label(), "mirrored", "{same}");
            assert_eq!(identity.elsewhere_note(same), None, "{same}");
        }
        // An HTTP/2 request to another authority, an absolute URL inside an HTTP/1 tunnel,
        // a site known by its address only: the hello would name them, or nothing.
        for other in ["https://other.example/", "https://a-site.example.evil.test/", "https://192.0.2.7/", "https://[2001:db8::1]:8443/", "https://a-site.example./"] {
            let sent_as = identity.for_url(other);
            assert_eq!(sent_as.label(), "nearest:chrome_149", "{other}");
            assert!(sent_as.why().contains("a-site.example"), "{}", sent_as.why());
            let note = identity.elsewhere_note(other).expect("no note");
            assert!(note.contains("a-site.example") && note.contains("nearest:chrome_149"), "{note}");
        }
        // Without TLS there is no hello at all.
        assert_eq!(identity.for_url("http://other.example/").label(), "mirrored");

        // A connection whose requests go elsewhere than its hello says is not the mirror's at all.
        let elsewhere = upstream.identity_for(Some(&facts), None, None, "localhost").await;
        assert_eq!(elsewhere.kind(), "nearest");
        assert!(elsewhere.why().contains("a-site.example") && elsewhere.why().contains("localhost"), "{}", elsewhere.why());

        // A hello that names no site is mirrored by a client that names none, to any host.
        let nameless = upstream.identity_for(Some(&chrome_facts(None).await), None, None, "localhost").await;
        assert_eq!((nameless.kind(), nameless.why()), ("mirrored", ""));
        for any in ["https://localhost/", "https://other.example/", "https://192.0.2.7/"] {
            assert_eq!(nameless.for_url(any).label(), "mirrored", "{any}");
        }
    }

    /// A mirrored client connection's upstream client is its own, and lives as long as
    /// anything of that connection does: a response still arriving when the connection's
    /// identity is let go of is read to its end, and then nothing is left.
    #[tokio::test]
    async fn a_mirrors_client_is_its_connections_own_and_outlives_it_for_a_response_in_flight() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (go_on, wait) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(tcp.read_u8().await.unwrap());
            }
            tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst").await.unwrap();
            let _ = wait.await;
            tcp.write_all(b" last").await.unwrap();
        });

        let upstream = Upstream::new(&UpstreamConfig::default()).unwrap();
        let facts = chrome_facts(Some("a-site.example")).await;
        let identity = upstream.identity_for(Some(&facts), None, None, "a-site.example").await;
        let other = upstream.identity_for(Some(&facts), None, None, "a-site.example").await;
        assert_eq!((identity.label(), other.label()), ("mirrored", "mirrored"));
        assert!(!Arc::ptr_eq(&identity, &other), "two client connections got one identity");
        let request = |identity: &Arc<ClientIdentity>, allow_local: bool| UpstreamRequest {
            method: "GET".into(),
            url: format!("http://{addr}/"),
            version: HttpVersion::H1,
            headers: Vec::new(),
            body: None,
            allow_local,
            connect_to: None,
            identity: Some(identity.clone()),
        };
        let mut res = upstream.send(request(&identity, true)).await.unwrap();
        // The client is the identity's own, not one of the shared ones; the other
        // connection's identity has none of it.
        assert_eq!((identity.own.lock().unwrap().len(), other.own.lock().unwrap().len()), (1, 0));
        assert_eq!(upstream.clients.lock().unwrap().len(), 1, "a mirror's client was put among the shared ones");
        // One per way of resolving names, as the shared ones are: the guard against local
        // targets and an address the client chose are clients of their own.
        let guarded = upstream.send(request(&identity, false)).await;
        assert!(matches!(guarded, Err(UpstreamError::LocalTarget(_))), "a client from the network was taken to loopback");
        let _ = upstream.client(&identity, true, None, None).unwrap();
        let _ = upstream.client(&identity, false, Some(("a-site.example", addr)), None).unwrap();
        let _ = upstream.client(&identity, false, Some(("A-Site.Example", addr)), None).unwrap();
        assert_eq!(identity.own.lock().unwrap().len(), 3);

        // The client connection ends: its identity is let go of. The response goes on.
        let gone = Arc::downgrade(&identity);
        drop(identity);
        assert!(gone.upgrade().is_some(), "the response in flight does not hold its client");
        go_on.send(()).unwrap();
        let mut body = Vec::new();
        while let Some(piece) = futures_util::StreamExt::next(&mut res.body).await {
            body.extend_from_slice(&piece.expect("the response broke off when its connection's identity went"));
        }
        assert_eq!(body, b"first last");
        drop(res);
        assert!(gone.upgrade().is_none(), "the mirror's clients are still held when nothing of its connection is left");
    }

    #[test]
    fn every_profile_has_a_name() {
        let names = profile_names();
        assert_eq!(names.len(), Profile::VARIANTS.len());
        assert!(names.iter().any(|n| n == DEFAULT_PROFILE));
    }
}
