//! The accept loops and HTTP/1 as a client speaks it to the proxy: absolute-form requests on
//! the proxy port, and (after `CONNECT` or SOCKS5) origin-form requests inside a tunnel.
//!
//! One exchange is one loop that moves four things at once without holding any of them in
//! memory: the request body from the client to the upstream client, the response head, the
//! response body to the client, and both bodies into the session as they pass.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::Probe;
use crate::ca::Ca;
use crate::connstore::{Closing, ConnRecord};
use crate::http1::{self, BodyReader, Framing, HeadError, Header, RequestHead, ResponseHead};
use crate::process::Process;
use crate::rules::Where;
use crate::rules::apply::HeldBody;
use crate::rules::body::Buffered;
use crate::session::{ExchangeMeta, ExchangeWriter, Outcome, Session};
use crate::tls::AlpnCache;
use crate::connstore::ClientFacts;
use crate::h2srv::ClientH2;
use crate::upstream::{BodyStream, ClientIdentity, HttpVersion, Upstream, UpstreamError, UpstreamRequest};

/// A connection as the proxy handles it: any byte stream that can move between tasks.
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

/// What every connection of a running proxy shares.
pub(crate) struct Shared {
    pub session: Arc<Session>,
    pub upstream: Upstream,
    pub ca: Ca,
    pub passthrough: Vec<String>,
    pub focus: Vec<String>,
    pub probe: Probe,
    /// The upstream side's own: it learns there what sites choose for mirrored hellos.
    pub alpn: Arc<AlpnCache>,
    /// The upstream proxy, for what the proxy dials itself: the ALPN probe and tunnels.
    pub upstream_proxy: Option<String>,
    /// Extra roots for what the proxy dials itself (an upgrade to a TLS site).
    pub extra_roots_pem: Option<String>,
    pub connect_timeout: Duration,
    /// `max_connections` as the limit on open files allows ([`crate::fdlimit`]).
    pub limits: crate::Limits,
    /// What is served at once under the limit on open files: also the UDP flows' caps.
    pub budget: crate::fdlimit::Budget,
    pub local_targets: crate::LocalTargets,
    /// One permit per client connection being served.
    pub connections: Arc<tokio::sync::Semaphore>,
    pub tasks: Tasks,
    pub http_addr: SocketAddr,
    pub socks_addr: Option<SocketAddr>,
    pub control: Option<std::path::PathBuf>,
    /// Where the CA lives, and beside it what [`crate::sysproxy`] saved of the system's
    /// proxy settings.
    pub config_dir: std::path::PathBuf,
    /// True once the proxy has stopped.
    pub stopped: tokio::sync::watch::Sender<bool>,
    pub stopping: tokio::sync::Mutex<()>,
    /// The Data API server of this run, until the proxy stops.
    pub api: Mutex<Option<crate::api::ApiServer>>,
    /// The rule set in force ([`crate::rules`]). It is replaced whole, never changed: an
    /// exchange takes it once ([`Shared::rules`]) and finishes under what it took.
    pub rules: std::sync::RwLock<Arc<crate::rules::Active>>,
    /// The rule file: what `rules` was read from, and where a new set is written.
    pub rules_file: std::path::PathBuf,
    /// Held while rules are being set: the file and the set in force change together.
    pub rules_setting: Mutex<()>,
    /// The exchanges that breakpoints hold ([`crate::rules::hold`]).
    pub holds: crate::rules::Holds,
    /// The bridge to the Chrome extension, when this run has one.
    pub bridge: Option<Arc<crate::bridge::Bridge>>,
    /// The WireGuard endpoint and the network stack behind it, when this run has them,
    /// until the proxy stops or WireGuard is switched off.
    pub wireguard: Mutex<Option<Arc<crate::wg::Stack>>>,
    /// The WireGuard state file this run uses: the one it was started with, else
    /// `wireguard.json` in the configuration directory. Where WireGuard switched on through
    /// the control socket keeps its devices.
    pub wireguard_state: std::path::PathBuf,
    /// The QUIC server side ([`crate::quic`]), once something needed it: the `--h3`
    /// listener, or WireGuard.
    pub quic: Mutex<Option<Arc<crate::quic::QuicSide>>>,
    /// The UDP ports of a device's traffic that are read as QUIC.
    pub quic_ports: Vec<u16>,
    /// How HTTP/3 requests go to sites.
    pub h3_upstream: crate::H3Upstream,
    /// The browser this proxy launched ([`crate::browser`]), while it has one.
    pub browser: Mutex<Option<crate::browser::Running>>,
    /// What each client (a WireGuard device, an address at the `--h3` listener) holds of
    /// `connections`, its TCP and its QUIC connections together.
    pub shares: Arc<crate::wg::stack::Shares>,
    /// This run's own id among proxies: the browser profile's lock names it (two proxies in
    /// one process have one process id).
    pub instance: String,
    /// The bandwidth a `per_host` throttle gives each host ([`crate::throttle`]).
    pub throttles: crate::throttle::Hosts,
    /// The proxy's own sessions and how many are kept ([`crate::autosave`]).
    pub auto_save: crate::autosave::AutoSave,
    /// This run's marker, locked while it runs: its session is in use. `None` for a session
    /// that is not one of the proxy's own.
    pub auto_save_marker: Option<std::fs::File>,
    /// What the limits removed since the start.
    pub auto_saved: Mutex<crate::autosave::Tally>,
    /// What the limits' first pass removed, once it is done (`None` until then).
    pub auto_save_start: tokio::sync::watch::Sender<Option<Vec<crate::autosave::Removed>>>,
    /// The mirror of the session (`--mirror`), when there is one ([`crate::replica`]).
    pub replica: Option<Arc<crate::replica::Replica>>,
    /// The reverse proxies and port forwards, as they listen ([`crate::reverse`]).
    pub reverse: Vec<Arc<crate::reverse::Listening>>,
    pub forward: Vec<Arc<crate::reverse::Forwarding>>,
    /// `--allow`: the clients from the network that are served ([`crate::access`]).
    pub allow: Vec<crate::access::Cidr>,
    /// The clients refused, by address.
    pub refused: crate::access::Refusals,
    /// Tests only: the address the accept paths take every client to come from, in place of
    /// the loopback one it has.
    #[cfg(test)]
    pub seen_as: Mutex<Option<std::net::IpAddr>>,
}

impl Shared {
    /// Whether a client that connected from `peer` is served ([`crate::access::admits`]);
    /// one that is not is counted.
    pub fn admit(&self, peer: SocketAddr) -> bool {
        let peer = self.as_seen(peer);
        if crate::access::admits(peer.ip(), &self.allow) {
            return true;
        }
        self.refused.count(peer.ip());
        false
    }

    /// The client at `peer` as the proxy takes it: itself (in the tests, the address it is
    /// to be taken for, `seen_as`).
    pub fn as_seen(&self, peer: SocketAddr) -> SocketAddr {
        #[cfg(test)]
        let peer = SocketAddr::new(self.seen_as.lock().unwrap_or_else(|e| e.into_inner()).unwrap_or(peer.ip()), peer.port());
        peer
    }

    /// The rule set in force now.
    pub fn rules(&self) -> Arc<crate::rules::Active> {
        self.rules.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replaces the rule set: all of it is checked, then the file is written, then the new
    /// set is in force. When a rule is wrong or the file cannot be written, nothing has
    /// changed and the error says what was wrong (a rule by its id).
    pub fn set_rules(&self, rules: crate::rules::Rules) -> Result<(), String> {
        let active = crate::rules::Active::compile(rules)?;
        let _one_at_a_time = self.rules_setting.lock().unwrap_or_else(|e| e.into_inner());
        active.rules().save(&self.rules_file).map_err(|e| format!("the rules were not set: the rule file could not be written ({e}); the rules in force are the ones from before"))?;
        self.upstream.resolver().set(active.dns().to_vec());
        *self.rules.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(active);
        Ok(())
    }
}

/// One client connection.
#[derive(Clone)]
pub(crate) struct ConnCtx {
    pub shared: Arc<Shared>,
    /// The peer, `ip:port`.
    pub client: String,
    /// Who the peer is, asked at most once however many records the connection gets.
    pub owner: Arc<Owner>,
    /// Whether this client may be taken to loopback, link-local and unspecified addresses.
    pub local_ok: bool,
    /// Set inside a tunnel that was asked for by address while the ClientHello named the
    /// site: the name, and the address the client chose for it.
    pub chosen: Option<Arc<(String, SocketAddr)>>,
    /// What every exchange on this connection must say about it (a failed ALPN probe).
    pub notes: Arc<Vec<String>>,
    /// The connection's record, once it has one: from the moment a tunnel's first bytes are
    /// there, or the first request on the proxy port.
    pub conn: Option<Arc<ConnRecord>>,
    /// The identity this connection's requests go to sites with, once it is decided: for a
    /// TLS client that speaks HTTP/1, when its handshake is done. (An HTTP/2 client's is
    /// decided at its first request and kept by what serves it.)
    pub identity: Option<Arc<ClientIdentity>>,
    /// The WireGuard peer whose connection this is, by its name; `None` for a client that
    /// came to one of the proxy's own ports.
    pub peer: Option<Arc<str>>,
    /// The name that peer asked the proxy's DNS for and was told this connection's
    /// address for ([`crate::wg::dns`]): what the connection is called when its client
    /// names no site itself.
    pub asked: Option<Arc<str>>,
    /// The connection came to the proxy port without `CONNECT`, from the browser the proxy
    /// launched ([`crate::browser`]): where its requests go is their own `Host` (or
    /// `:authority`), never the tunnel's, and never the proxy itself.
    pub transparent: bool,
    /// The connection's bandwidth when a throttle slows it ([`crate::throttle`]): shared by
    /// everything that comes on it, its streams and the tunnel it asked for among them.
    pub throttle: Arc<crate::throttle::Pair>,
    /// The connection came to a reverse proxy ([`crate::reverse`]): every request on it goes
    /// to that one's target, whatever it names.
    pub reverse: Option<Arc<crate::reverse::Listening>>,
}

/// Who opened a connection that did not come to one of the proxy's ports: a WireGuard
/// peer, whose TCP connection to some address the proxy took.
pub(crate) struct Redirected {
    /// The peer's name.
    pub peer: Arc<str>,
    /// Its address in the tunnel, and the connection's port there.
    pub src: SocketAddr,
    /// The name it last asked the proxy's DNS for that was answered with the address it
    /// now connects to, when there is one.
    pub asked: Option<Arc<str>>,
}

/// Serves a connection that was on its way to `dst` and was taken by the proxy: exactly
/// as if its client had asked the SOCKS port for `dst` by address. What the tunnel carries
/// is decided by its first bytes ([`crate::tls::after_connect`]): TLS to a site that is
/// intercepted is terminated, plain HTTP is read, the rest is passed through — under the
/// same rules, limits and recording as every other client's.
///
/// The client is one from the network: this machine's own services are refused to it
/// unless local targets are allowed for everybody. Its process cannot be known.
pub(crate) async fn serve_redirected<IO: Io>(io: IO, dst: SocketAddr, origin: Redirected, shared: Arc<Shared>) {
    let ctx = ConnCtx {
        client: origin.src.to_string(),
        // No address of the proxy's own on this connection: nobody is looked for.
        owner: Arc::new(Owner::new(origin.src, None)),
        local_ok: crate::tls::local_targets_allowed(shared.local_targets, origin.src.ip()),
        shared,
        chosen: None,
        notes: Arc::default(),
        conn: None,
        identity: None,
        peer: Some(origin.peer),
        asked: origin.asked,
        transparent: false,
        throttle: Arc::default(),
        reverse: None,
    };
    crate::tls::after_connect(io, &dst.ip().to_string(), dst.port(), "wireguard", &ctx).await;
}

/// How long a device may take to send the head of a request for the proxy's own page.
const OWN_PAGE_PATIENCE: std::time::Duration = std::time::Duration::from_secs(10);

/// Serves a peer's connection to the server's own address, port 80: the page with the
/// certificate steps and the certificate ([`crate::caserve`]), which also says that the
/// device is connected through WireGuard, and as which peer. One request, answered and
/// recorded as a request for `http://geist.proxy/…` is for every client; then the
/// connection is closed.
///
/// Whatever the request names as its host — the name, the address, another site in an
/// absolute URL — the answer is this page or its 404: nothing that arrives here is sent
/// anywhere. What is not an HTTP request is answered 400, or not at all.
pub(crate) async fn serve_own_page<IO: Io>(io: IO, origin: Redirected, shared: Arc<Shared>) {
    let (read, mut write) = tokio::io::split(io);
    let mut read = BufReader::new(read);
    let head = match tokio::time::timeout(OWN_PAGE_PATIENCE, http1::read_request_head(&mut read)).await {
        Ok(Ok(head)) => head,
        Ok(Err(http1::HeadError::Closed)) | Err(_) => return,
        Ok(Err(e)) => {
            let _ = write.write_all(&simple_response(400, "Bad Request", &e.to_string(), true)).await;
            let _ = write.shutdown().await;
            return;
        }
    };
    // The path, whatever it came with; under the one name this page has.
    let path = match head.target.split_once("://") {
        Some((_, rest)) => rest.find(['/', '?', '#']).map_or("/", |at| &rest[at..]),
        None => head.target.as_str(),
    };
    let url = format!("http://{}{}{path}", crate::caserve::MAGIC_HOST, if path.starts_with('/') { "" } else { "/" });
    let meta = ExchangeMeta {
        client: origin.src.to_string(),
        host: crate::caserve::MAGIC_HOST.to_string(),
        method: head.method.clone(),
        url: url.clone(),
        proto: format!("HTTP/1.{}", head.version),
        upstream: shared.upstream.label().to_string(),
        req_headers: head.headers.clone(),
        req_headers_normalised: false,
        req_head_raw: Some(head.raw.clone()),
        conn: None,
        stream: None,
    };
    match shared.session.begin(meta) {
        Ok(record) => {
            answer_magic(&mut write, &head.method, &url, record, &shared, Some(&origin.peer)).await;
        }
        Err(e) => {
            let _ = write.write_all(&simple_response(500, "Internal Server Error", &format!("session: {e}"), true)).await;
        }
    }
    let _ = write.shutdown().await;
}

/// The two addresses of an accepted connection, and the process that has its other end
/// ([`crate::process`]) once somebody has asked.
pub(crate) struct Owner {
    peer: SocketAddr,
    /// The proxy's own address on this connection: what the client connected to. `None`
    /// when the system would not say; then nobody is looked for.
    local: Option<SocketAddr>,
    found: tokio::sync::OnceCell<Option<Process>>,
}

impl Owner {
    pub fn new(peer: SocketAddr, local: Option<SocketAddr>) -> Owner {
        Owner { peer, local, found: tokio::sync::OnceCell::new() }
    }
}

/// Decides the identity of a TLS client's connection from what its record holds — the
/// ClientHello and, for HTTP/2, `h2` (what the client opened with, and its first stream's
/// id) and its first request's User-Agent — and puts it on the record. `host` is the host
/// the connection's requests go to (on HTTP/2: its first request's): a mirror is the
/// client's hello only for the site that hello names.
///
/// A reverse proxy's client connected to the proxy, not to the site: a hello of its that
/// names no server was not meant for a site without a name, and is shown as the nearest
/// profile of its family, which names the target.
pub(crate) async fn identify(ctx: &ConnCtx, conn: &ConnRecord, h2: Option<(&ClientH2, u32)>, user_agent: Option<&str>, host: &str) -> Arc<ClientIdentity> {
    let shared = &ctx.shared;
    let facts = conn.client_facts().map(|facts| match h2 {
        Some((h2, _)) => ClientFacts { hello: facts.hello.clone(), h2: Some(h2.clone()) },
        None => ClientFacts::clone(&facts),
    });
    let nameless = facts.as_ref().filter(|facts| ctx.reverse.is_some() && shared.upstream.mirrors() && facts.hello.sni().is_none());
    let identity = match nameless {
        Some(facts) => shared.upstream.nearest_for(
            &facts.hello,
            user_agent,
            format!(
                "the client connected to the reverse proxy without naming a server in its ClientHello, and its requests go to {host}: the site is shown \
                 the nearest profile of its family, which names {host}"
            ),
        ),
        None => shared.upstream.identity_for(facts.as_ref(), h2.map(|(_, stream)| stream), user_agent, host).await,
    };
    conn.identity(identity.kind(), identity.profile(), identity.why());
    identity
}

/// Puts on an exchange's record what its request goes out as: only a request that goes out
/// over TLS has an identity to speak of. It is the connection's, unless that is the mirror
/// of a hello that names another site than `url` is for: then what stands in, and a note.
pub(crate) fn claim_identity(record: &mut ExchangeWriter, identity: Option<&Arc<ClientIdentity>>, url: &str) {
    let Some(identity) = identity.filter(|_| url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"))) else { return };
    record.identity(identity.for_url(url).label());
    if let Some(note) = identity.elsewhere_note(url) {
        record.note(&note);
    }
}

impl ConnCtx {
    /// Whether this connection may be taken to `host:port` when that is on this machine
    /// (loopback, link-local, unspecified): as `local_ok` says — and, on a reverse proxy,
    /// to that one's own target, whoever the client is, unless local targets are refused to
    /// everybody: the operator chose it. Only to it: a request a rule sends elsewhere is
    /// judged as every client's.
    pub fn local_ok_at(&self, host: &str, port: u16) -> bool {
        if self.local_ok {
            return true;
        }
        let Some(listening) = &self.reverse else { return false };
        let target = &listening.spec.target;
        let same = |a: &str, b: &str| {
            let plain = |text: &str| text.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
            let (a, b) = (plain(a), plain(b));
            match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
                (Ok(a), Ok(b)) => a == b,
                _ => a == b,
            }
        };
        self.shared.local_targets != crate::LocalTargets::Never && target.port == port && same(&target.host, host)
    }

    /// [`ConnCtx::local_ok_at`] for the site `url` names.
    pub fn local_ok_for(&self, url: &str) -> bool {
        let scheme = url.split_once("://").map_or("http", |(scheme, _)| scheme).to_ascii_lowercase();
        self.local_ok || crate::tls::url_target(url, &scheme).is_some_and(|(host, port)| self.local_ok_at(&host, port))
    }

    /// Begins this connection's record ([`Session::connection`]) and has the client's
    /// process looked for, beside the connection: the lookup runs on a thread for blocking
    /// work, nothing here waits for it, and the record is told when the answer is there —
    /// also when the connection has ended by then. A connection is looked up once: a second
    /// record of it (requests on the proxy port, then a `CONNECT`) gets the same answer.
    pub fn begin_record(&self, target: &str, via: &str) -> Arc<ConnRecord> {
        let conn = self.shared.session.connection_from(&self.client, target, via, self.peer.as_deref(), self.asked.as_deref());
        let owner = self.owner.clone();
        // A connection that is not recorded has nowhere to put the answer.
        if let Some(local) = owner.local.filter(|_| conn.number().is_some() && crate::process::can_know(owner.peer)) {
            conn.process_awaited();
            let record = conn.clone();
            // Among the proxy's tasks: a stop ends the waiting, and the record is then
            // written without an answer instead of after the session has been let go of.
            self.shared.tasks.spawn(async move {
                let peer = owner.peer;
                let lookup = || async move { tokio::task::spawn_blocking(move || crate::process::of_local_peer(peer, local)).await.ok().flatten() };
                match owner.found.get_or_init(lookup).await {
                    Some(process) => record.process(process),
                    None => record.process_unknown(),
                }
            });
        }
        conn
    }

    /// What the throttle, when it is on and matches, makes of an exchange for `url` (the
    /// client's), by `method`: on this connection's buckets, or the host's.
    pub fn shaper(&self, method: &str, url: &str) -> Option<crate::throttle::Shaper> {
        let rules = self.shared.rules();
        let throttle = rules.throttle().filter(|throttle| throttle.for_request(method, url))?;
        Some(crate::throttle::Shaper::new(throttle, &self.throttle, &self.shared.throttles, &host_of(url)))
    }

    /// The same for a tunnel to `port` of a host known by `names` (the site's name last,
    /// when it has one), carrying `scheme` when that is known.
    pub fn tunnel_shaper(&self, rules: &crate::rules::Active, names: &[&str], port: u16, scheme: Option<&str>) -> Option<crate::throttle::Shaper> {
        let throttle = rules.throttle().filter(|throttle| throttle.for_tunnel(names, port, scheme))?;
        Some(crate::throttle::Shaper::new(throttle, &self.throttle, &self.shared.throttles, names.last().copied().unwrap_or_default()))
    }

    /// The address the client chose for the host of `url`, when it chose one: requests for
    /// that name and port go there, not to wherever the proxy would resolve the name.
    pub fn chosen_for(&self, url: &str) -> Option<SocketAddr> {
        let (name, addr) = &**self.chosen.as_ref()?;
        let https = url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"));
        let (host, port) = crate::tls::url_target(url, if https { "https" } else { "http" })?;
        (host.eq_ignore_ascii_case(name) && port == addr.port()).then_some(*addr)
    }

    /// Puts on an exchange's record where its request went: the address the upstream
    /// connection leads to. Through an upstream proxy that is the proxy's, and where the
    /// site is nobody here knows: nothing is recorded.
    pub fn site_addr(&self, record: &mut ExchangeWriter, went_to: Option<SocketAddr>) {
        if let Some(addr) = went_to.filter(|_| self.shared.upstream_proxy.is_none()) {
            record.remote_addr(addr);
        }
    }

    /// What the record must say when the client chose an address and the request did not
    /// go there (`went_to` is where the upstream connection leads).
    pub fn chosen_note(&self, url: &str, went_to: Option<SocketAddr>) -> Option<String> {
        let chosen = self.chosen_for(url)?;
        if went_to == Some(chosen) {
            return None;
        }
        let name = &self.chosen.as_ref()?.0;
        Some(match (&self.shared.upstream_proxy, went_to) {
            (Some(_), _) => format!(
                "client connected to {chosen} for {name}; the request went through the upstream proxy, which resolved \
                 {name} itself: it may have reached another address"
            ),
            (None, Some(other)) => format!("client connected to {chosen} for {name}; the request went to {other}"),
            (None, None) => format!("client connected to {chosen} for {name}; where the request went is not known"),
        })
    }
}

/// Every task of the proxy that serves clients, so that stopping can end them all. A task
/// that is ended drops what it holds: an exchange in flight is thereby written incomplete.
pub(crate) struct Tasks {
    set: Mutex<JoinSet<()>>,
    closed: AtomicBool,
}

impl Tasks {
    pub fn new() -> Tasks {
        Tasks { set: Mutex::new(JoinSet::new()), closed: AtomicBool::new(false) }
    }

    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        // Forget the ones that are done.
        while set.try_join_next().is_some() {}
        set.spawn(task);
    }

    /// Whether the proxy is stopping or has stopped: nothing is spawned any more.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Ends every task without waiting for them to be gone, for when nobody can wait.
    pub fn abort(&self) {
        let mut set = self.set.lock().unwrap_or_else(|e| e.into_inner());
        self.closed.store(true, Ordering::SeqCst);
        set.abort_all();
    }

    /// Ends every task and waits until they are gone. Nothing can be spawned afterwards.
    pub async fn shutdown(&self) {
        let mut set = {
            let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
            self.closed.store(true, Ordering::SeqCst);
            std::mem::take(&mut *guard)
        };
        set.shutdown().await;
    }
}

/// A stream with bytes put back in front of it: what was read while deciding what the
/// connection is, or past the end of a `CONNECT` head.
pub(crate) struct Rewind<IO> {
    prefix: Bytes,
    io: IO,
}

impl<IO> Rewind<IO> {
    pub fn new(io: IO, prefix: Bytes) -> Rewind<IO> {
        Rewind { prefix, io }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Rewind<IO> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Rewind<IO> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Accepts clients of both ports until the task is ended. One task for the two, so that
/// the cap on connections is one count: a place among the connections served is taken
/// first, and beyond the cap a client waits in the listen queue instead of being accepted
/// and then left alone.
pub(crate) fn spawn_listeners(http: TcpListener, socks: Option<TcpListener>, shared: Arc<Shared>) {
    let accept = shared.clone();
    shared.tasks.spawn(async move {
        loop {
            let Ok(place) = accept.connections.clone().acquire_owned().await else { return };
            let accepted = tokio::select! {
                accepted = http.accept() => accepted.map(|(tcp, peer)| (tcp, peer, false)),
                accepted = async {
                    match &socks {
                        Some(socks) => socks.accept().await,
                        None => std::future::pending().await,
                    }
                } => accepted.map(|(tcp, peer)| (tcp, peer, true)),
            };
            let (mut tcp, peer, is_socks) = match accepted {
                Ok(accepted) => accepted,
                // Out of file descriptors, most likely: wait for some to come back.
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            // A client `--allow` does not let in is closed before a byte is read or written.
            if !accept.admit(peer) {
                drop(tcp);
                continue;
            }
            let _ = tcp.set_nodelay(true);
            let ctx = ConnCtx {
                shared: accept.clone(),
                client: peer.to_string(),
                owner: Arc::new(Owner::new(peer, tcp.local_addr().ok())),
                local_ok: crate::tls::local_targets_allowed(accept.local_targets, peer.ip()),
                chosen: None,
                notes: Arc::default(),
                conn: None,
                identity: None,
                peer: None,
                asked: None,
                transparent: false,
                throttle: Arc::default(),
                reverse: None,
            };
            accept.tasks.spawn(async move {
                let _place = place;
                if is_socks {
                    // A client that stops in the middle of the handshake is let go of.
                    let handshake = tokio::time::timeout(ctx.shared.limits.handshake, crate::socks5::handshake(&mut tcp)).await;
                    if let Ok(Ok((host, port))) = handshake {
                        crate::tls::after_connect(tcp, &host, port, "socks5", &ctx).await;
                    }
                    return;
                }
                // While a browser the proxy launched runs, a client on this machine may come
                // without CONNECT: that browser, whose resolver rule sends every host here.
                // TLS is read by the name its hello gives; plain HTTP is a request in origin
                // form. From anybody else, and otherwise, the port is the proxy it was.
                let ctx = ConnCtx { transparent: peer.ip().to_canonical().is_loopback() && crate::browser::runs(&ctx.shared), ..ctx };
                if ctx.transparent && starts_with_tls(&tcp, ctx.shared.limits.idle).await {
                    return crate::tls::transparent(tcp, &ctx).await;
                }
                if let Some(connect) = serve_http1(tcp, "http", None, &ctx).await {
                    proxy_connect(connect, &ctx).await;
                }
            });
        }
    });
}

/// Accepts the clients of one more listener (a reverse proxy, a port forward) until the
/// proxy stops, each served by `serve` among the proxy's tasks. Its clients count among the
/// connections served at once, as those of the proxy ports do.
pub(crate) fn spawn_accepting<F, Fut>(listener: TcpListener, shared: Arc<Shared>, serve: F)
where
    F: Fn(tokio::net::TcpStream, SocketAddr, Arc<Shared>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let accept = shared.clone();
    shared.tasks.spawn(async move {
        loop {
            let Ok(place) = accept.connections.clone().acquire_owned().await else { return };
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                // Out of file descriptors, most likely: wait for some to come back.
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            // A client `--allow` does not let in is closed before a byte is read or written.
            if !accept.admit(peer) {
                drop(tcp);
                continue;
            }
            let _ = tcp.set_nodelay(true);
            let served = serve(tcp, peer, accept.clone());
            accept.tasks.spawn(async move {
                let _place = place;
                served.await;
            });
        }
    });
}

/// Whether the first byte a client sends is that of a TLS handshake record. Nothing is taken
/// from the connection; a client that says nothing within `patience`, or closes, is not.
pub(crate) async fn starts_with_tls(tcp: &tokio::net::TcpStream, patience: Duration) -> bool {
    let mut first = [0u8; 1];
    matches!(tokio::time::timeout(patience, tcp.peek(&mut first)).await, Ok(Ok(1)) if first[0] == 0x16)
}

/// Whether `host:port` is the proxy itself: one of its proxy ports, on an address of this
/// machine (a name is looked up). A request of the launched browser for it would come back
/// to the proxy as another such request, and so on: it is refused.
pub(crate) async fn is_the_proxy(shared: &Shared, host: &str, port: u16) -> bool {
    // Its proxy ports, and its reverse proxies and forwards, which would send it round too.
    let own = port == shared.http_addr.port()
        || shared.socks_addr.is_some_and(|socks| socks.port() == port)
        || shared.reverse.iter().any(|listening| listening.addr.port() == port)
        || shared.forward.iter().any(|forwarding| forwarding.addr.port() == port);
    if !own {
        return false;
    }
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return crate::tls::is_local_target(ip);
    }
    if crate::tls::is_localhost_name(host) {
        return true;
    }
    // As every path resolves it: a name a `dns` rule sends here is the proxy too.
    match tokio::time::timeout(shared.connect_timeout, shared.upstream.resolver().lookup(host, port)).await {
        Ok(Ok(found)) => found.addrs.into_iter().any(|addr| crate::tls::is_local_target(addr.ip())),
        _ => false,
    }
}

/// The reason a request of the launched browser for the proxy itself is refused with.
pub(crate) const THE_PROXY_ITSELF: &str = "the request is for the proxy itself (its own port on this machine): it is not sent round";

/// Answers a `CONNECT` and hands the tunnel on.
async fn proxy_connect<IO: Io>(connect: ConnectRequest<IO>, ctx: &ConnCtx) {
    let ConnectRequest { head, mut io } = connect;
    let Some((host, port)) = split_host_port(&head.target) else {
        let reason = format!("CONNECT target {:?} is not host:port", head.target);
        record_rejected(ctx, &head.method, &head.target, head.headers, &head.raw, &reason);
        let _ = io.write_all(&simple_response(400, "Bad Request", &reason, true)).await;
        let _ = io.shutdown().await;
        return;
    };
    if io.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_err() || io.flush().await.is_err() {
        return;
    }
    // A client that asks for a tunnel is a proxy client, whoever else runs: what is in the
    // tunnel goes where the tunnel goes, never where a request's `Host` says.
    let ctx = &ConnCtx { transparent: false, ..ctx.clone() };
    crate::tls::after_connect(io, &host, port, "connect", ctx).await;
}

/// `host:port` or `[v6]:port` taken apart; the host without brackets.
pub(crate) fn split_host_port(target: &str) -> Option<(String, u16)> {
    let (host, port) = target.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    (!host.is_empty() && !host.contains(['/', '@', ' '])).then(|| (host.to_string(), port))
}

/// The authority of a URL for `host` and `port`: brackets around IPv6, the scheme's own
/// port left out.
pub(crate) fn authority_for(scheme: &str, host: &str, port: u16) -> String {
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    let default = if scheme == "https" { 443 } else { 80 };
    if port == default { host } else { format!("{host}:{port}") }
}

/// The host of an absolute URL, without user, brackets and port.
pub(crate) fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or_default().to_string();
    }
    authority.split(':').next().unwrap_or_default().to_string()
}

/// The client of a stream (HTTP/2, HTTP/3) cut the exchange off — reset its stream, stopped
/// reading the response (STOP_SENDING), went away: said on its record, which ends
/// incomplete.
fn cut_off(record: &mut ExchangeWriter, why: &io::Error) {
    record.note(&format!("the client cut the exchange off: {why}"));
}

/// A short answer of the proxy's own.
pub(crate) fn simple_response(status: u16, reason: &str, text: &str, close: bool) -> Vec<u8> {
    let body = format!("geist: {text}\n");
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\n",
        body.len()
    );
    if close {
        head.push_str("connection: close\r\n");
    }
    head.push_str("\r\n");
    head.push_str(&body);
    head.into_bytes()
}

/// Records a request the proxy refused itself, as a failed exchange.
pub(crate) fn record_rejected(ctx: &ConnCtx, method: &str, url: &str, headers: Vec<Header>, head_raw: &[u8], error: &str) {
    let meta = ExchangeMeta {
        client: ctx.client.clone(),
        host: host_of(url),
        method: method.to_string(),
        url: url.to_string(),
        proto: "HTTP/1.1".to_string(),
        upstream: ctx.shared.upstream.label().to_string(),
        req_headers: headers,
        req_headers_normalised: false,
        req_head_raw: Some(head_raw.to_vec()),
        conn: ctx.conn.as_ref().and_then(|conn| conn.number()),
        stream: None,
    };
    if let Ok(writer) = ctx.shared.session.begin(meta) {
        let _ = writer.finish(Outcome::Failed(error.to_string()));
    }
}

/// A `CONNECT` read on the proxy port, with the connection it came on.
pub(crate) struct ConnectRequest<IO> {
    pub head: RequestHead,
    pub io: Rewind<IO>,
}

enum Next {
    KeepAlive,
    Close,
}

/// The context with the connection's record in it. A tunnel has its record before anything
/// is served in it. On the proxy port the record begins here, with the first request that
/// is not a `CONNECT` (a connection that only asks for a tunnel is that tunnel's record,
/// and one that never says anything is none): `own` keeps it, and ends it when the serving
/// ends.
fn recorded<'a>(ctx: &'a ConnCtx, own: &'a mut Option<(ConnCtx, Closing)>) -> &'a ConnCtx {
    if ctx.conn.is_some() {
        return ctx;
    }
    let (ctx, _) = own.get_or_insert_with(|| {
        // A reverse proxy's connection is to its target, and says so.
        let conn = match &ctx.reverse {
            Some(listening) => ctx.begin_record(&listening.spec.target.authority(), "reverse"),
            None => ctx.begin_record("", if ctx.transparent { "browser" } else { "plain" }),
        };
        // The launched browser's plain HTTP is read here as every proxy client's is, and so is
        // a reverse proxy's.
        if ctx.transparent || ctx.reverse.is_some() {
            conn.intercepted(true);
        }
        let closing = conn.closing();
        (ConnCtx { conn: Some(conn), ..ctx.clone() }, closing)
    });
    ctx
}

/// Serves HTTP/1 requests one after another until the client closes or a message ends the
/// connection. `authority` is the tunnel's target (`host[:port]`, as a URL carries it) when
/// the requests are in origin form; without one, on the proxy port, they must be in
/// absolute form. A `CONNECT` on the proxy port is returned to the caller unanswered.
pub(crate) async fn serve_http1<IO: Io>(io: IO, scheme: &str, authority: Option<&str>, ctx: &ConnCtx) -> Option<ConnectRequest<IO>> {
    let (r, mut w) = tokio::io::split(io);
    let mut r = BufReader::new(r);
    // What was read of a head that is then refused: the only record of what came.
    let mut seen = Vec::new();
    let limits = ctx.shared.limits;
    let mut own = None;
    // Whether the connection is the launched browser's ([`ConnCtx::transparent`]). TLS that
    // came without CONNECT is (it has a tunnel's authority here). On the proxy port it is
    // decided by the first request: in origin form it is the browser's, sent here by its
    // resolver rule; in absolute form (or a CONNECT) it is a proxy client's, as every client
    // of the port was before a browser ran. A head that cannot be read is nobody's.
    let undecided = authority.is_none() && ctx.transparent;
    let mut here = ConnCtx { transparent: ctx.transparent && !undecided, ..ctx.clone() };
    loop {
        // Idle: before the first request and between requests. Nothing is taken from the
        // connection here, so nothing is lost when the wait is given up.
        match tokio::time::timeout(limits.idle, r.fill_buf()).await {
            Ok(Ok(buf)) if !buf.is_empty() => {}
            // Closed, failed, or silent for too long: not an exchange.
            _ => break,
        }
        let head = match tokio::time::timeout(limits.head, http1::read_request_head_keeping(&mut r, &mut seen)).await {
            Ok(Ok(head)) => head,
            Ok(Err(HeadError::Closed)) => break,
            // A head that was begun and not finished in time.
            Err(_) => {
                seen.truncate(http1::MAX_HEAD);
                let reason = format!("the request head was not complete after {} s", limits.head.as_secs_f32());
                record_rejected(recorded(&here, &mut own), "-", "-", Vec::new(), &seen, &format!("{reason}; the proxy answered 408"));
                let _ = w.write_all(&simple_response(408, "Request Timeout", &reason, true)).await;
                break;
            }
            Ok(Err(e)) => {
                let reason = e.to_string();
                record_rejected(recorded(&here, &mut own), "-", "-", Vec::new(), &seen, &format!("{reason}; the proxy answered 400"));
                let _ = w.write_all(&simple_response(400, "Bad Request", &reason, true)).await;
                break;
            }
        };
        if authority.is_none() && head.method.eq_ignore_ascii_case("CONNECT") {
            let buffered = Bytes::copy_from_slice(r.buffer());
            let io = r.into_inner().unsplit(w);
            return Some(ConnectRequest { head, io: Rewind::new(io, buffered) });
        }
        if undecided && own.is_none() {
            here.transparent = head.target.starts_with('/');
        }
        // The launched browser's request in origin form says where it goes in `Host` alone:
        // the proxy port's own requests (`http://`) and those in its TLS, whose name says
        // nothing of the port. Never to the proxy itself.
        let from_host = (here.transparent && head.target.starts_with('/')).then(|| http1::header(&head.headers, "host").map(|host| String::from_utf8_lossy(host).trim().to_string())).flatten();
        let authority = from_host.as_deref().filter(|host| !host.is_empty()).or(authority);
        let ctx = recorded(&here, &mut own);
        if ctx.transparent
            && let Some((host, port)) = authority.and_then(|authority| crate::tls::url_target(&format!("{scheme}://{authority}/"), scheme))
            && is_the_proxy(&ctx.shared, &host, port).await
        {
            record_rejected(ctx, &head.method, &head.target, head.headers, &head.raw, &format!("{THE_PROXY_ITSELF}; the proxy answered 400"));
            let _ = w.write_all(&simple_response(400, "Bad Request", THE_PROXY_ITSELF, true)).await;
            break;
        }
        if crate::tls::is_upgrade(&head) {
            let buffered = Bytes::copy_from_slice(r.buffer());
            let io = Rewind::new(r.into_inner().unsplit(w), buffered);
            crate::tls::tunnel_upgrade(io, head, scheme, authority, ctx).await;
            return None;
        }
        match exchange(&mut r, &mut w, head, scheme, authority, ctx).await {
            Next::KeepAlive => {}
            Next::Close => break,
        }
    }
    let _ = w.shutdown().await;
    None
}

/// The absolute URL a request is for, or why it cannot be served here.
pub(crate) fn request_url(head: &RequestHead, scheme: &str, authority: Option<&str>) -> Result<String, String> {
    let target = head.target.as_str();
    let lower = target.get(..8).unwrap_or(target).to_ascii_lowercase();
    match authority {
        None if lower.starts_with("http://") => Ok(target.to_string()),
        None if target.starts_with('/') => {
            Err("origin-form request on the proxy port: this is a proxy, ask it for an absolute URL".to_string())
        }
        None => Err(format!("request target {target:?} is not an http:// URL")),
        Some(_) if lower.starts_with("http://") || lower.starts_with("https://") => Ok(target.to_string()),
        Some(authority) if target.starts_with('/') => Ok(format!("{scheme}://{authority}{target}")),
        Some(_) => Err(format!("request target {target:?} is neither a path nor a URL")),
    }
}

/// Whether `name`'s values, read as a comma separated list, contain `token`.
pub(crate) fn has_token(headers: &[Header], name: &str, token: &str) -> bool {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name))
        .flat_map(|h| h.value.split(|b| *b == b','))
        .any(|t| t.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

/// The request body on its way from the client's connection into the channel the upstream
/// client reads from, and into the session.
struct Upload<R> {
    body: BodyReader<R>,
    tx: Option<mpsc::Sender<io::Result<Bytes>>>,
    pending: Option<io::Result<Bytes>>,
    /// The client's side failed while its body was being read.
    broken: bool,
}

impl<R: tokio::io::AsyncBufRead + Unpin> Upload<R> {
    fn active(&self) -> bool {
        self.tx.is_some()
    }

    /// One step: read a piece, or hand the piece read on; once the body is through, watch
    /// the connection instead. Returns true when the client has gone away while nothing
    /// more was expected of it. Dropping the future loses nothing.
    async fn step(&mut self, record: &mut ExchangeWriter) -> bool {
        // A handle of its own, so that `self.tx` can be let go of below.
        let Some(tx) = self.tx.clone() else {
            self.body.peer_closed().await;
            return true;
        };
        self.forward(tx, record).await;
        false
    }

    async fn forward(&mut self, tx: mpsc::Sender<io::Result<Bytes>>, record: &mut ExchangeWriter) {
        if self.pending.is_some() {
            match tx.reserve().await {
                Ok(permit) => {
                    if let Some(piece) = self.pending.take() {
                        let last = piece.is_err();
                        permit.send(piece);
                        if last {
                            self.tx = None;
                        }
                    }
                }
                // The upstream client let go of the body: it answered early, or failed.
                Err(_) => self.tx = None,
            }
            return;
        }
        match self.body.chunk().await {
            Ok(Some(piece)) => {
                let _ = record.request_body(&piece);
                self.pending = Some(Ok(piece));
            }
            // Dropping the sender is the end of the stream.
            Ok(None) => {
                self.tx = None;
                record.request_sent();
                note_request_trailers(record, self.body.take_trailers());
            }
            Err(e) => {
                self.broken = true;
                self.pending = Some(Err(e));
            }
        }
    }
}

/// Puts a request's trailers on record, and that they went no further: the upstream client
/// is handed the body as a stream of bytes, which has no place for them.
pub(crate) fn note_request_trailers(record: &mut ExchangeWriter, trailers: Vec<Header>) {
    if trailers.is_empty() {
        return;
    }
    let names: Vec<&str> = trailers.iter().map(|h| h.name.as_str()).collect();
    record.note(&format!("the request trailers ({}) are recorded but were not sent on to the site", names.join(", ")));
    record.request_trailers(trailers);
}

/// Puts on an exchange's record which `dns` rule resolves the host of `url`, when one does
/// ([`crate::upstream::Upstream::spoof_note`]).
pub(crate) fn note_spoof(shared: &Shared, record: &mut ExchangeWriter, url: &str, connect_to: Option<SocketAddr>) {
    if let Some((id, note)) = shared.upstream.spoof_note(url, connect_to) {
        record.rules(&id.into_iter().collect::<Vec<_>>());
        record.note(&note);
    }
}

/// The fields a response ended with, taken out of the slot the upstream client filled.
pub(crate) fn take_trailers(slot: &crate::upstream::Trailers) -> Vec<Header> {
    slot.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default()
}

/// A channel's receiving end as the body stream the upstream client reads.
pub(crate) fn channel_body(rx: mpsc::Receiver<io::Result<Bytes>>) -> BodyStream {
    Box::pin(futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|piece| (piece, rx)) }))
}

/// Response headers that belong to the hop between the site and the upstream client.
pub(crate) fn is_hop_header(name: &str) -> bool {
    ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"].iter().any(|hop| name.eq_ignore_ascii_case(hop))
}

pub(crate) fn reason_phrase(status: u16) -> &'static str {
    http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("Unknown")
}

/// Answers a request for `http://geist.proxy/…` ([`crate::caserve`]): the page with the
/// steps and the CA's certificate, from the proxy itself. It is recorded like any other
/// exchange and goes nowhere: no name is resolved, no site is contacted, for any client.
/// The connection is closed after it; whatever body the request had is not read.
///
/// `peer` is the WireGuard peer that asks, when it is one: its page says so.
async fn answer_magic<W: AsyncWrite + Unpin>(w: &mut W, method: &str, url: &str, mut record: ExchangeWriter, shared: &Shared, peer: Option<&str>) -> Next {
    record.note(&format!(
        "answered by the proxy: {} is the proxy's own page with its CA certificate; the request was not sent anywhere",
        crate::caserve::MAGIC_HOST
    ));
    let answer = match peer {
        Some(peer) => crate::caserve::respond_to_peer(&shared.ca, peer, method, url),
        None => crate::caserve::respond(&shared.ca, Some(shared.http_addr), method, url),
    };
    record.request_sent();
    record.response_head(answer.status, answer.headers.clone());
    let _ = record.response_body(&answer.body);
    record.response_done();
    let written = async {
        w.write_all(&answer.to_bytes()).await?;
        w.flush().await
    };
    let outcome = if written.await.is_ok() { Outcome::Complete } else { Outcome::Incomplete };
    let _ = record.finish(outcome);
    Next::Close
}

/// Answers a request with what a rule made the answer ([`crate::rules::apply::request`]):
/// nothing goes to a site. The connection is kept when the client asked for that and the
/// request had no body; a body is not read, and the connection ends with the answer.
///
/// The body is written as it is read: of a mapped file one piece is in memory at a time,
/// and a client that reads slowly slows the reading down.
async fn answer_canned<W: AsyncWrite + Unpin>(w: &mut W, mut canned: crate::rules::Canned, head_only: bool, close: bool, mut record: ExchangeWriter) -> Next {
    record.response_head(canned.status, canned.headers.clone());
    let mut headers = std::mem::take(&mut canned.headers);
    if close {
        headers.push(Header::new("connection", b"close"));
    }
    let head = ResponseHead { status: canned.status, reason: reason_phrase(canned.status).to_string(), version: 1, headers };
    let mut delivered = w.write_all(&http1::write_response_head(&head)).await.is_ok();
    let mut failed = None;
    while !head_only && delivered {
        match canned.chunk().await {
            Ok(Some(piece)) => {
                let _ = record.response_body(&piece);
                delivered = w.write_all(&piece).await.is_ok();
            }
            Ok(None) => break,
            // The file ended before the length the head promised: the message cannot be
            // completed, and the connection ends with it.
            Err(e) => failed = Some(format!("the answer could not be completed: {e}")),
        }
        if failed.is_some() {
            break;
        }
    }
    record.response_done();
    delivered = delivered && failed.is_none() && w.flush().await.is_ok();
    let _ = record.finish(match failed {
        Some(why) => Outcome::Failed(why),
        None if delivered => Outcome::Complete,
        None => Outcome::Incomplete,
    });
    if delivered && !close { Next::KeepAlive } else { Next::Close }
}

/// One request and its response.
async fn exchange<R, W>(
    r: &mut BufReader<R>,
    w: &mut W,
    mut head: RequestHead,
    scheme: &str,
    authority: Option<&str>,
    ctx: &ConnCtx,
) -> Next
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // A reverse proxy's request goes to its target, whatever it names.
    let url = match &ctx.reverse {
        Some(listening) => listening.spec.url_for(&head.target),
        None => request_url(&head, scheme, authority),
    };
    let url = match url {
        Ok(url) => url,
        Err(reason) => {
            record_rejected(ctx, &head.method, &head.target, head.headers, &head.raw, &format!("{reason}; the proxy answered 400"));
            let _ = w.write_all(&simple_response(400, "Bad Request", &reason, true)).await;
            return Next::Close;
        }
    };
    let shared = &ctx.shared;
    // A request Chrome made for the bridge says so with a marker that is not the client's
    // to send on: it comes off before the head is recorded or forwarded.
    let bridged = crate::bridge::claim(shared, &mut head.headers, Some(&mut head.raw));
    let framing = http1::request_framing(&head);
    let has_body = !matches!(framing, Framing::None | Framing::Length(0));
    let keep_alive = if head.version == 0 {
        has_token(&head.headers, "connection", "keep-alive") || has_token(&head.headers, "proxy-connection", "keep-alive")
    } else {
        !has_token(&head.headers, "connection", "close") && !has_token(&head.headers, "proxy-connection", "close")
    };

    let meta = ExchangeMeta {
        client: ctx.client.clone(),
        host: host_of(&url),
        method: head.method.clone(),
        url: url.clone(),
        proto: format!("HTTP/1.{}", head.version),
        upstream: shared.upstream.label().to_string(),
        req_headers: head.headers.clone(),
        req_headers_normalised: false,
        req_head_raw: Some(head.raw.clone()),
        conn: ctx.conn.as_ref().and_then(|conn| conn.number()),
        stream: None,
    };
    let mut record = match shared.session.begin(meta) {
        Ok(record) => record,
        Err(e) => {
            let _ = w.write_all(&simple_response(500, "Internal Server Error", &format!("session: {e}"), true)).await;
            return Next::Close;
        }
    };
    crate::bridge::link(shared, bridged, &mut record);
    // What leaves is the target's head; the client's is on the record.
    if let Some(listening) = &ctx.reverse {
        crate::reverse::retarget(listening, &mut record, &head.method, &url, &mut head.headers);
    }
    if crate::caserve::is_magic(&url) {
        return answer_magic(w, &head.method, &url, record, shared, ctx.peer.as_deref()).await;
    }
    // The throttle, when one slows this request ([`crate::throttle`]).
    let shaper = ctx.shaper(&head.method, &url);
    // The rules, before anything is said to the client or to a site.
    let mut ruled = match crate::rules::apply::request(shared, &mut record, &head.method, &url, &head.headers) {
        crate::rules::apply::Request::Untouched => None,
        crate::rules::apply::Request::Forward(ruled) => Some(ruled),
        crate::rules::apply::Request::Answer(canned) => {
            let head_only = head.method.eq_ignore_ascii_case("HEAD");
            return answer_canned(w, canned, head_only, !keep_alive || has_body, record).await;
        }
        // The connection ends without a byte: that is all a client is told.
        crate::rules::apply::Request::Drop(why) => {
            let _ = record.finish(Outcome::Failed(why));
            return Next::Close;
        }
    };
    // A request body a rule wants to change is read whole first ([`crate::rules::body`]):
    // nothing has left for the site, and a client that waits to be told to go on is told.
    let expects_continue = has_body && has_token(&head.headers, "expect", "100-continue");
    let mut reader = BodyReader::new(&mut *r, framing);
    // The body when it is all here, as it leaves; or the first of it, read already, when
    // it was too large to be taken whole.
    let (mut whole_request, mut read_ahead) = (None, None);
    let buffered = has_body && ruled.as_deref().is_some_and(|ruled| ruled.wants_request_body());
    if buffered && let Some(ruled) = ruled.as_deref_mut() {
        if expects_continue && (w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() || w.flush().await.is_err()) {
            let _ = record.finish(Outcome::Incomplete);
            return Next::Close;
        }
        let pieces = Box::pin(futures_util::stream::unfold(&mut reader, |reader| async move {
            match reader.chunk().await {
                Ok(Some(piece)) => Some((Ok(piece), reader)),
                Ok(None) => None,
                Err(e) => Some((Err(e), reader)),
            }
        }));
        // Without the stream, which holds on to the connection.
        let read = match crate::rules::body::buffer_for_edit(pieces, crate::rules::body::EDIT_CAP).await {
            Buffered::Whole(body) => Buffered::Whole(body),
            Buffered::TooLarge { head, .. } => Buffered::TooLarge { head, rest: () },
            Buffered::Broken { head, error } => Buffered::Broken { head, error },
        };
        match read {
            Buffered::Whole(body) => {
                let _ = record.request_body(&body);
                note_request_trailers(&mut record, reader.take_trailers());
                let changed = crate::rules::apply::request_body(ruled, &mut record, &body);
                whole_request = Some(changed.unwrap_or(body));
            }
            // It goes on as it came: what was read first, the rest as it comes.
            Buffered::TooLarge { head, rest: () } => {
                let _ = record.request_body(&head);
                crate::rules::apply::body_too_large(ruled, &mut record, Where::Request);
                read_ahead = Some(Ok(Bytes::from(head)));
            }
            // The client went away in the middle of its own request.
            Buffered::Broken { head, .. } => {
                let _ = record.request_body(&head);
                let _ = record.finish(Outcome::Incomplete);
                return Next::Close;
            }
        }
    }
    // A breakpoint holds the request here: nothing of it has left, no connection to the
    // site has been asked for. The client is watched meanwhile, where that can be done
    // without taking anything from it (once its body is through).
    if let Some(ruled) = ruled.as_deref_mut() {
        let too_large = read_ahead.is_some();
        let body = match &whole_request {
            Some(whole) => HeldBody::Whole(whole),
            None if too_large => HeldBody::TooLarge,
            None => HeldBody::None,
        };
        if let Some(holding) = crate::rules::apply::hold_request(ruled, &mut record, body) {
            let decision = tokio::select! {
                decision = shared.holds.hold_as(holding) => Some(decision),
                _ = reader.peer_closed() => None,
            };
            // Ended here, the client gets no answer: its connection is closed.
            if let Err(ended) = crate::rules::apply::request_released(shared, ruled, &mut record, decision, &mut whole_request, too_large) {
                let _ = record.finish(ended.outcome());
                return Next::Close;
            }
        }
    }
    // What leaves: the client's request, or what the rules made of it.
    let (method, url, headers) = match &ruled {
        Some(ruled) => (ruled.out.method.clone(), ruled.out.url.clone(), ruled.out.headers.clone()),
        None => (head.method.clone(), url, head.headers.clone()),
    };
    claim_identity(&mut record, ctx.identity.as_ref(), &url);
    // A request that came without TLS and leaves with it (Map Remote to an https:// URL):
    // its connection has no identity, and the site is shown what such a request always is.
    // So does a request a reverse proxy took over plain HTTP for an https:// target.
    if (ruled.is_some() || ctx.reverse.is_some()) && ctx.identity.is_none() && url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:")) {
        let shown = shared.upstream.fixed();
        record.identity(shown.label());
        record.note(&match ctx.reverse.is_some() {
            true => format!(
                "identity: the client spoke plain HTTP to the reverse proxy and sent no ClientHello: the site was shown {}, as for a request that came on no TLS connection",
                shown.label()
            ),
            false => format!(
                "identity: the client sent no ClientHello (it asked over http://) and the rules sent its request to an https:// URL: the site was shown {}, as for a request that came on no TLS connection",
                shown.label()
            ),
        });
    }
    for note in ctx.notes.iter().cloned().chain(http1::spelling_notes(&head)) {
        record.note(&note);
    }
    if let Some(note) = crate::upstream::not_forwarded_note(&headers, HttpVersion::H1) {
        record.note(&note);
    }
    if head.version == 0 {
        record.note("the client spoke HTTP/1.0; the request went to the site as HTTP/1.1, which is all the upstream client speaks of HTTP/1");
    }

    if expects_continue {
        record.note("the proxy answered `Expect: 100-continue` itself with `100 Continue`; the header was forwarded as sent");
        // A request whose body was read first has been told already.
        if !buffered && (w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() || w.flush().await.is_err()) {
            let _ = record.finish(Outcome::Incomplete);
            return Next::Close;
        }
    }
    // (A body the rules changed leaves under a `content-length` of its own.)
    if matches!(framing, Framing::Chunked) && !ruled.as_deref().is_some_and(|ruled| ruled.body_changed()) {
        record.note(
            "the request body arrived chunked; the upstream client sent it on with its own `transfer-encoding: chunked` \
             line (lower case, after the client's headers)",
        );
    }

    let (tx, body) = match whole_request {
        // All of it is here: there is nothing more to take from the client.
        Some(whole) => (None, (!whole.is_empty()).then(|| crate::upstream::body_from(whole))),
        None if has_body => {
            let (tx, rx) = mpsc::channel(4);
            (Some(tx), Some(channel_body(rx)))
        }
        None => (None, None),
    };
    // A throttled request body goes as fast as the throttle lets it, and no faster is it
    // taken from the client: what waits is a piece, never the body.
    let body = match &shaper {
        Some(shaper) => {
            record.rules(&["throttle".to_string()]);
            record.note(&shaper.note);
            body.map(|body| shaper.upload(body))
        }
        None => body,
    };
    let connect_to = ctx.chosen_for(&url);
    note_spoof(shared, &mut record, &url, connect_to);
    let url_for_note = connect_to.map(|_| url.clone());
    let mut upload = Upload { body: reader, tx, pending: read_ahead, broken: false };
    record.upstream_called();
    if !upload.active() {
        record.request_sent();
    }
    // The response head is not delivered before the throttle's latency has passed since now.
    let hold_head = shaper.as_ref().filter(|shaper| !shaper.latency.is_zero()).map(|shaper| tokio::time::Instant::now() + shaper.latency);
    let allow_local = ctx.local_ok_for(&url);
    let send = shared.upstream.send(UpstreamRequest {
        method,
        url,
        version: HttpVersion::H1,
        headers,
        body,
        allow_local,
        connect_to,
        identity: ctx.identity.clone(),
    });
    tokio::pin!(send);

    // Nobody else reads the client's connection while the site is awaited: without the
    // watch in `step` a client that gave up on a silent site would never be let go of.
    let answer = loop {
        tokio::select! {
            answer = &mut send => break Some(answer),
            gone = upload.step(&mut record) => if gone { break None },
        }
    };
    let res = match answer {
        Some(Ok(res)) => res,
        // The client hung up before the site answered. Dropping `send` ends the request to
        // the site as well.
        None => {
            record.note("the client closed its connection before the site answered; the request to the site was dropped");
            let _ = record.finish(Outcome::Incomplete);
            return Next::Close;
        }
        // The client went away in the middle of its own request.
        Some(Err(_)) if upload.broken => {
            let _ = record.finish(Outcome::Incomplete);
            return Next::Close;
        }
        // Not a failure of the site: the proxy will not take this client there.
        Some(Err(UpstreamError::LocalTarget(why))) => {
            record.note("the proxy answered 403 Forbidden: the request was not sent anywhere");
            let _ = w.write_all(&simple_response(403, "Forbidden", &why, true)).await;
            let _ = w.flush().await;
            let _ = record.finish(Outcome::Failed(why));
            return Next::Close;
        }
        Some(Err(e)) => {
            let error = e.to_string();
            record.note("the proxy answered 502 Bad Gateway: there is no response from the site");
            let _ = w.write_all(&simple_response(502, "Bad Gateway", &error, true)).await;
            let _ = w.flush().await;
            let _ = record.finish(Outcome::Failed(error));
            return Next::Close;
        }
    };

    if let Some(note) = url_for_note.and_then(|url| ctx.chosen_note(&url, res.remote_addr)) {
        record.note(&note);
    }
    ctx.site_addr(&mut record, res.remote_addr);
    // The site's head goes on the record; what the rules make of it is what is delivered.
    let without_body = |status: u16| head.method.eq_ignore_ascii_case("HEAD") || (100..200).contains(&status) || status == 204 || status == 304;
    let mut answer = crate::rules::apply::response(ruled.as_deref(), &mut record, res.status, &res.headers, without_body(res.status));
    for why in res.reordered.iter().chain(&res.notes) {
        record.note(why);
    }
    let res_trailers = res.trailers;
    let mut body = res.body;
    // A response body a rule wants to change (or a breakpoint, to show) is read whole
    // before anything of the response is delivered. The client's connection is watched
    // meanwhile, as below.
    let (mut whole, mut too_large) = (None, false);
    if answer.wants_body()
        && let Some(ruled) = ruled.as_deref()
    {
        let buffering = crate::rules::body::buffer_for_edit(body, crate::rules::body::EDIT_CAP);
        tokio::pin!(buffering);
        let read = loop {
            tokio::select! {
                read = &mut buffering => break Some(read),
                gone = upload.step(&mut record) => if gone { break None },
            }
        };
        body = match read {
            None => {
                record.note("the client closed its connection before the response had come in full; nothing of it had been delivered");
                let _ = record.finish(Outcome::Incomplete);
                return Next::Close;
            }
            Some(Buffered::Whole(all)) => {
                let _ = record.response_body(&all);
                record.response_done();
                let changed = crate::rules::apply::response_body(ruled, &mut record, &mut answer, &all, false);
                whole = Some(changed.unwrap_or(all));
                crate::upstream::body_from(Bytes::new())
            }
            // It goes on as it came, and is recorded as it passes: what was read first,
            // then the rest.
            Some(Buffered::TooLarge { head, rest }) => {
                too_large = true;
                crate::rules::apply::body_too_large(ruled, &mut record, Where::Response);
                Box::pin(futures_util::stream::iter([Ok(Bytes::from(head))]).chain(rest))
            }
            Some(Buffered::Broken { head, error }) => {
                too_large = true;
                crate::rules::apply::body_broke_off(ruled, &mut record, Where::Response);
                Box::pin(futures_util::stream::iter([Ok(Bytes::from(head)), Err(error)]))
            }
        };
    }
    // A breakpoint holds the response here: the client has nothing of it, not a status
    // line. Its request body goes on to the site meanwhile, and it is watched.
    if let Some(ruled) = ruled.as_deref() {
        let held_body = match &whole {
            Some(whole) => HeldBody::Whole(whole),
            None if too_large => HeldBody::TooLarge,
            None => HeldBody::None,
        };
        if let Some(holding) = crate::rules::apply::hold_response(ruled, &mut record, &mut answer, held_body) {
            let waiting = shared.holds.hold_as(holding);
            tokio::pin!(waiting);
            let decision = loop {
                tokio::select! {
                    decision = &mut waiting => break Some(decision),
                    gone = upload.step(&mut record) => if gone { break None },
                }
            };
            // Ended here, the client gets no answer: its connection is closed.
            if let Err(ended) = crate::rules::apply::response_released(shared, &mut record, &mut answer, decision, &mut whole, too_large, false) {
                let _ = record.finish(ended.outcome());
                return Next::Close;
            }
        }
    }
    let whole_response = whole.is_some();
    if let Some(whole) = whole {
        body = crate::upstream::body_from(whole);
    }
    // The throttle's latency: the client is watched while it passes.
    if let Some(at) = hold_head {
        let waiting = tokio::time::sleep_until(at);
        tokio::pin!(waiting);
        loop {
            tokio::select! {
                () = &mut waiting => break,
                gone = upload.step(&mut record) => if gone {
                    record.note("the client closed its connection while the throttle's latency held the response back; nothing of it had been delivered");
                    let _ = record.finish(Outcome::Incomplete);
                    return Next::Close;
                },
            }
        }
    }
    if let Some(shaper) = &shaper {
        body = shaper.download(body);
    }
    let (status, res_headers) = (answer.status, &answer.headers);

    // The head for the client: the site's status and headers, the framing declared anew.
    let bodiless = without_body(status);
    // Only a chunked HTTP/1 message can end with trailers: a body that was changed, and
    // has a length for that, is sent in chunks all the same when trailers follow it.
    let trailers_follow = whole_response && answer.body_changed() && head.version >= 1 && res_trailers.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|fields| !fields.is_empty());
    if trailers_follow {
        record.note("the response ends with trailers: the changed body was sent to the client in chunks, not under the content-length the record says was delivered, because only a chunked HTTP/1 message can carry them");
    }
    let length = http1::header(res_headers, "content-length")
        .filter(|_| !trailers_follow)
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let mut headers: Vec<Header> = res_headers.iter().filter(|h| !is_hop_header(&h.name)).cloned().collect();
    let mut keep_alive = keep_alive;
    let mut chunked = false;
    if !bodiless && length.is_none() {
        headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
        if head.version >= 1 {
            chunked = true;
            headers.push(Header::new("transfer-encoding", b"chunked"));
        } else {
            // HTTP/1.0 knows no chunks: the body ends where the connection does.
            keep_alive = false;
        }
    }
    if !keep_alive {
        headers.push(Header::new("connection", b"close"));
    }
    let client_head = ResponseHead { status, reason: reason_phrase(status).to_string(), version: 1, headers };

    let mut out = BytesMut::from(&http1::write_response_head(&client_head)[..]);
    let mut body_done = bodiless;
    if bodiless {
        record.response_done();
    }
    let mut need_flush = false;
    let mut received: u64 = 0;
    // Set when the body ran past the length the client was told: what was sent is that
    // length, and the connection is closed after it.
    let mut overran: Option<String> = None;
    let outcome = loop {
        if out.is_empty() && body_done && !need_flush {
            break match overran.take() {
                Some(why) => Outcome::Failed(why),
                None => Outcome::Complete,
            };
        }
        tokio::select! {
            // Write what is waiting; once it is all out, flush.
            written = async {
                if out.is_empty() { w.flush().await.map(|()| None) } else { w.write(&out).await.map(Some) }
            }, if !out.is_empty() || need_flush => match written {
                Ok(Some(n)) if n > 0 => {
                    out.advance(n);
                    need_flush = true;
                }
                Ok(None) => need_flush = false,
                // The client is gone. What was recorded is what the site sent so far.
                _ => break Outcome::Incomplete,
            },
            // One piece at a time: a slow client slows the site down instead of filling memory.
            piece = body.next(), if out.is_empty() && !body_done => match piece {
                Some(Ok(piece)) => {
                    // (A body that was read whole is on the record already, as it came.)
                    if !whole_response {
                        let _ = record.response_body(&piece);
                    }
                    let before = received;
                    received += piece.len() as u64;
                    if chunked {
                        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                        out.extend_from_slice(&piece);
                        out.extend_from_slice(b"\r\n");
                    } else {
                        let (fits, over) = within_length(&piece, length, before);
                        out.extend_from_slice(fits);
                        if over {
                            // Never more than was declared: the bytes after it would be read as
                            // the next response on this connection.
                            let length = length.unwrap_or_default();
                            let why = format!(
                                "the response body ran past the content-length of {length} bytes the client was told: those {length} bytes were sent, \
                                 the rest was not, and the connection was closed"
                            );
                            record.note(&why);
                            overran = Some(why);
                            keep_alive = false;
                            body_done = true;
                            record.response_done();
                        }
                    }
                }
                Some(Err(e)) => break Outcome::Failed(format!("the response body broke off after {received} bytes: {e}")),
                None => {
                    body_done = true;
                    record.response_done();
                    let trailers = take_trailers(&res_trailers);
                    if chunked {
                        // The last chunk, then the trailers, then the blank line.
                        out.extend_from_slice(b"0\r\n");
                        for h in &trailers {
                            out.extend_from_slice(h.name.as_bytes());
                            out.extend_from_slice(b": ");
                            out.extend_from_slice(&h.value);
                            out.extend_from_slice(b"\r\n");
                        }
                        out.extend_from_slice(b"\r\n");
                    } else if !trailers.is_empty() {
                        record.note(
                            "the response trailers are recorded but could not be sent to the client: its response was not \
                             chunked, and only a chunked HTTP/1 message can end with trailers",
                        );
                    }
                    record.response_trailers(trailers);
                    if !chunked && let Some(length) = length && received != length {
                        break Outcome::Failed(format!("the response body ended after {received} of {length} bytes"));
                    }
                }
            },
            // Gone while the site is slow with the body: the write above would only notice
            // with the next piece.
            gone = upload.step(&mut record) => if gone { break Outcome::Incomplete },
        }
    };

    // A response that is whole does not make the exchange whole: the request may not be.
    let mut outcome = outcome;
    if outcome == Outcome::Complete && !upload.body.is_done() {
        record.note(
            "the response ended before the request body had been sent in full: the site answered without waiting for it. \
             What is recorded of the request body is what had passed until then",
        );
        outcome = Outcome::Incomplete;
    }
    // A request body the site never finished reading is still on the connection.
    let reusable = keep_alive && outcome == Outcome::Complete && !upload.active() && upload.body.is_done();
    let _ = record.finish(outcome);
    if reusable { Next::KeepAlive } else { Next::Close }
}

// ---------------------------------------------------------------------------------------
// One request of a client stream, HTTP/2 or HTTP/3: the path both share.

/// The request body of a client stream, as the stream's own server side delivers it.
pub(crate) trait StreamBody: Send + 'static {
    /// The next piece of the body; `None` at its end, after which [`Self::trailers`] has
    /// what followed it. An error when the client reset the stream or went away. Dropping
    /// the future loses nothing.
    fn data(&mut self) -> impl Future<Output = Option<io::Result<Bytes>>> + Send + '_;
    /// The fields the client sent after the body, once `data` has returned `None`.
    fn trailers(&mut self) -> Vec<Header>;
    /// Whether the client has ended the request and all of it has come, taken or not:
    /// `data` then gives what is left without waiting.
    fn is_received(&self) -> bool;
    /// Whether the client has ended the request and all of it has been taken.
    fn is_end_stream(&self) -> bool;
    /// Nobody takes the body for a while (a breakpoint holds the exchange), or it is taken
    /// again: a stream that waits must not stall the others of its connection.
    fn park(&mut self, parked: bool);
}

/// The response side of a client stream. What is queued leaves as the client lets it:
/// wait for [`Self::sent`] before queueing more.
pub(crate) trait StreamOut: Send + 'static {
    /// Queues the response head: `:status`, then `headers` in their order.
    fn send_head(&mut self, status: u16, headers: Vec<Header>, end_stream: bool) -> io::Result<()>;
    fn send_data(&mut self, data: Bytes, end_stream: bool) -> io::Result<()>;
    /// Queues the fields that end the response.
    fn send_trailers(&mut self, trailers: Vec<Header>) -> io::Result<()>;
    /// Queues an informational response (1xx, `103 Early Hints`) ahead of the response.
    /// Not every stream can carry one: an error says why not.
    fn send_informational(&mut self, status: u16, headers: Vec<Header>) -> io::Result<()> {
        let _ = (status, headers);
        Err(io::Error::new(io::ErrorKind::Unsupported, "the proxy's HTTP/2 server sends no informational responses"))
    }
    /// Waits until everything queued has been written; an error when the stream ended with
    /// some of it unwritten.
    fn sent(&self) -> impl Future<Output = io::Result<()>> + Send + '_;
    /// Waits until the stream ends otherwise than by its response ending: the client gave
    /// it up, its connection is gone, or it was reset from here. Returns why.
    fn cancelled(&self) -> impl Future<Output = io::Error> + Send + '_;
    /// Ends the stream at once, whatever was queued.
    fn reset(&mut self, why: Reset);
}

/// Why a stream is ended from the proxy's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reset {
    /// Nothing went wrong: the exchange is given up (a rule dropped it, a breakpoint was
    /// aborted). HTTP/2 `CANCEL`, HTTP/3 `H3_REQUEST_CANCELLED`.
    Cancel,
    /// The response could not be completed. HTTP/2 `INTERNAL_ERROR`, HTTP/3 `H3_INTERNAL_ERROR`.
    Internal,
}

/// Which protocol a client stream is, and with it how its request goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamProto {
    /// HTTP/2: the site is spoken to in HTTP/2 as well.
    H2,
    /// HTTP/3: to the site over TCP, in the version the site chooses (`--h3-upstream h2`),
    /// or over QUIC (`--h3-upstream quic`).
    H3,
}

/// A request as a client stream brought it: the stream's id on its connection, the fields
/// (the pseudo-headers first), and the two halves of the stream.
pub(crate) struct StreamRequest<B, O> {
    pub stream: u64,
    pub headers: Vec<Header>,
    pub body: B,
    pub out: O,
    pub proto: StreamProto,
}

/// The request body on its way from the client's stream to the upstream client and into
/// the session. Taking a piece off the stream is what gives the client window for more:
/// one piece waits here, a few in the channel, the rest with the client.
struct StreamUpload<B> {
    recv: B,
    tx: Option<mpsc::Sender<io::Result<Bytes>>>,
    pending: Option<io::Result<Bytes>>,
    /// The client's stream failed (or was reset) while its body was being read.
    broken: bool,
}

impl<B: StreamBody> StreamUpload<B> {
    fn active(&self) -> bool {
        self.tx.is_some()
    }

    /// One step: read a piece, or hand the piece read on. Dropping the future loses nothing.
    async fn step(&mut self, record: &mut ExchangeWriter) {
        let Some(tx) = self.tx.clone() else { return std::future::pending().await };
        if self.pending.is_some() {
            match tx.reserve().await {
                Ok(permit) => {
                    if let Some(piece) = self.pending.take() {
                        if piece.is_err() {
                            self.tx = None;
                        }
                        permit.send(piece);
                    }
                }
                Err(_) => self.tx = None,
            }
            return;
        }
        match self.recv.data().await {
            Some(Ok(piece)) => {
                let _ = record.request_body(&piece);
                self.pending = Some(Ok(piece));
            }
            // The end of the body, and after it the trailers when there are any.
            None => {
                self.tx = None;
                record.request_sent();
                note_request_trailers(record, self.recv.trailers());
            }
            Some(Err(e)) => {
                self.broken = true;
                self.pending = Some(Err(e));
            }
        }
    }
}

/// The fields of `headers` that can go to a client of a stream (HTTP/2, HTTP/3): names in
/// lower case, no hop-by-hop field. A name or value that cannot be carried stays in the
/// record and is left out here.
pub(crate) fn for_stream_client(headers: &[Header]) -> Vec<Header> {
    headers
        .iter()
        .filter(|h| !is_hop_header(&h.name) && !h.name.starts_with(':'))
        .map(|h| Header { name: h.name.to_ascii_lowercase(), value: h.value.clone() })
        .filter(|h| crate::h2srv::field_ok(h.name.as_bytes(), &h.value))
        .collect()
}

/// A short answer of the proxy's own on a stream. The stream ends with it.
fn stream_text_response<O: StreamOut>(out: &mut O, status: u16, text: &str) {
    let body = Bytes::from(format!("geist: {text}\n"));
    let headers = vec![Header::new("content-type", b"text/plain; charset=utf-8"), Header::new("content-length", body.len().to_string().as_bytes())];
    if out.send_head(status, headers, false).is_ok() {
        let _ = out.send_data(body, true);
    }
}

/// Answers a stream with what a rule made the answer ([`crate::rules::apply::request`]):
/// nothing goes to a site. A request body that is still coming is not read.
///
/// The body is queued as it is read and as the client's windows let it out: of a mapped
/// file one piece is in memory at a time.
async fn stream_answer_canned<O: StreamOut>(mut out: O, mut canned: crate::rules::Canned, head_only: bool, mut record: ExchangeWriter) {
    record.response_head(canned.status, canned.headers.clone());
    let bodiless = head_only || canned.is_empty();
    let mut outcome = Outcome::Complete;
    if out.send_head(canned.status, for_stream_client(&canned.headers), bodiless).is_err() {
        outcome = Outcome::Incomplete;
    }
    while !bodiless && outcome == Outcome::Complete {
        match canned.chunk().await {
            Ok(Some(piece)) => {
                let _ = record.response_body(&piece);
                // A body that is all there ends the stream with its one piece.
                let last = canned.file.is_none();
                if out.send_data(piece, last).is_err() || out.sent().await.is_err() {
                    outcome = Outcome::Incomplete;
                }
                if last {
                    break;
                }
            }
            Ok(None) => {
                if out.send_data(Bytes::new(), true).is_err() {
                    outcome = Outcome::Incomplete;
                }
                break;
            }
            // The file ended before the length the head promised.
            Err(e) => {
                out.reset(Reset::Internal);
                outcome = Outcome::Failed(format!("the answer could not be completed: {e}"));
            }
        }
    }
    record.response_done();
    // Written as the client's windows allow; an error is the client taking the stream back.
    if outcome == Outcome::Complete && out.sent().await.is_err() {
        outcome = Outcome::Incomplete;
    }
    let _ = record.finish(outcome);
}

/// One request of a client stream and its response: HTTP/2 ([`crate::h2_inbound`]) and
/// HTTP/3 ([`crate::quic`]) alike. The rules, breakpoints, the bridge's marker, the
/// identity, the recording: all of it here, once. `authority` is the tunnel's target, used
/// for a request that names none itself.
///
/// A request's fields are recorded as the stream's server side handed them over: exactly
/// as on the wire for HTTP/2 (the pseudo-headers first, in the client's order, then the
/// others in the client's order); for HTTP/3 in the order `h3` gives them, which is not the
/// client's (`req_headers_normalised`). They go to the upstream client in that order,
/// without the pseudo-headers.
pub(crate) async fn serve_stream<B: StreamBody, O: StreamOut>(request: StreamRequest<B, O>, authority: &str, ctx: &ConnCtx, identity: Option<Arc<ClientIdentity>>) {
    let shared = &ctx.shared;
    let StreamRequest { stream, headers: mut req_headers, body: mut recv, mut out, proto } = request;
    // The marker of a request Chrome made for the bridge comes off before anything else
    // is made of the fields (see [`crate::bridge`]).
    let bridged = crate::bridge::claim(shared, &mut req_headers, None);
    let pseudo = |name: &str| req_headers.iter().find(|h| h.name == name).map(|h| String::from_utf8_lossy(&h.value).into_owned());
    let method = pseudo(":method").unwrap_or_default();
    let scheme = pseudo(":scheme").unwrap_or_else(|| "https".to_string());
    let named = pseudo(":authority").filter(|a| !a.is_empty());
    let path = pseudo(":path").unwrap_or_else(|| "/".to_string());
    // A reverse proxy's stream goes to its target, whatever it names.
    let url = match &ctx.reverse {
        Some(listening) => listening.spec.url_for(&path).unwrap_or_else(|_| format!("{}/", listening.spec.target.url())),
        None => format!("{scheme}://{}{path}", named.as_deref().unwrap_or(authority)),
    };

    let meta = ExchangeMeta {
        client: ctx.client.clone(),
        host: host_of(&url),
        method: method.clone(),
        url: url.clone(),
        proto: match proto {
            StreamProto::H2 => HttpVersion::H2.as_str().to_string(),
            StreamProto::H3 => "HTTP/3".to_string(),
        },
        upstream: shared.upstream.label().to_string(),
        req_headers: req_headers.clone(),
        req_headers_normalised: proto == StreamProto::H3,
        req_head_raw: None,
        conn: ctx.conn.as_ref().and_then(|conn| conn.number()),
        stream: Some(stream),
    };
    let Ok(mut record) = shared.session.begin(meta) else {
        out.reset(Reset::Internal);
        return;
    };
    if let Some(listening) = &ctx.reverse {
        crate::reverse::retarget(listening, &mut record, &method, &url, &mut req_headers);
    }
    // The launched browser's request for the proxy itself goes nowhere.
    if ctx.transparent
        && let Some((host, port)) = crate::tls::url_target(&url, &scheme)
        && is_the_proxy(shared, &host, port).await
    {
        stream_text_response(&mut out, 400, THE_PROXY_ITSELF);
        let _ = record.finish(Outcome::Failed(THE_PROXY_ITSELF.to_string()));
        return;
    }

    crate::bridge::link(shared, bridged, &mut record);
    // The throttle, when one slows this request ([`crate::throttle`]): on the buckets of the
    // client's connection, which its streams share.
    let shaper = ctx.shaper(&method, &url);
    // The rules, before anything is said to the client or to a site.
    let mut ruled = match crate::rules::apply::request(shared, &mut record, &method, &url, &req_headers) {
        crate::rules::apply::Request::Untouched => None,
        crate::rules::apply::Request::Forward(ruled) => Some(ruled),
        crate::rules::apply::Request::Answer(canned) => return stream_answer_canned(out, canned, method.eq_ignore_ascii_case("HEAD"), record).await,
        // The stream is reset; the connection and its other streams go on.
        crate::rules::apply::Request::Drop(why) => {
            out.reset(Reset::Cancel);
            let _ = record.finish(Outcome::Failed(why));
            return;
        }
    };
    // A request body a rule wants to change is read whole first ([`crate::rules::body`]):
    // nothing has left for the site. Taking it off the stream gives the client its window
    // back, so the connection's other streams are not held up by it.
    let (mut whole_request, mut read_ahead) = (None, None);
    if !recv.is_end_stream()
        && let Some(ruled) = ruled.as_deref_mut().filter(|ruled| ruled.wants_request_body())
    {
        let pieces = Box::pin(futures_util::stream::unfold(&mut recv, |recv| async move { recv.data().await.map(|piece| (piece, recv)) }));
        let read = tokio::select! {
            read = crate::rules::body::buffer_for_edit(pieces, crate::rules::body::EDIT_CAP) => Some(match read {
                Buffered::Whole(body) => Buffered::Whole(body),
                Buffered::TooLarge { head, .. } => Buffered::TooLarge { head, rest: () },
                Buffered::Broken { head, error } => Buffered::Broken { head, error },
            }),
            why = out.cancelled() => {
                cut_off(&mut record, &why);
                None
            }
        };
        match read {
            Some(Buffered::Whole(body)) => {
                let _ = record.request_body(&body);
                note_request_trailers(&mut record, recv.trailers());
                let changed = crate::rules::apply::request_body(ruled, &mut record, &body);
                whole_request = Some(changed.unwrap_or(body));
            }
            // It goes on as it came: what was read first, the rest as it comes.
            Some(Buffered::TooLarge { head, rest: () }) => {
                let _ = record.request_body(&head);
                crate::rules::apply::body_too_large(ruled, &mut record, Where::Request);
                read_ahead = Some(Ok(Bytes::from(head)));
            }
            // The client took the stream back, or its body broke off.
            Some(Buffered::Broken { head, .. }) => {
                let _ = record.request_body(&head);
                let _ = record.finish(Outcome::Incomplete);
                return;
            }
            None => {
                let _ = record.finish(Outcome::Incomplete);
                return;
            }
        }
    }
    // A breakpoint holds the request here: nothing of it has left. The connection's other
    // streams go on: what the client still sends of a body too large to be taken whole
    // waits on this stream without being counted against the connection.
    if let Some(ruled) = ruled.as_deref_mut() {
        let too_large = read_ahead.is_some();
        let body = match &whole_request {
            Some(whole) => HeldBody::Whole(whole),
            None if too_large => HeldBody::TooLarge,
            None => HeldBody::None,
        };
        if let Some(holding) = crate::rules::apply::hold_request(ruled, &mut record, body) {
            recv.park(true);
            let decision = tokio::select! {
                decision = shared.holds.hold_as(holding) => Some(decision),
                why = out.cancelled() => {
                    cut_off(&mut record, &why);
                    None
                }
            };
            recv.park(false);
            // Ended here, the client gets no answer: its stream is reset.
            if let Err(ended) = crate::rules::apply::request_released(shared, ruled, &mut record, decision, &mut whole_request, too_large) {
                out.reset(Reset::Cancel);
                let _ = record.finish(ended.outcome());
                return;
            }
        }
    }
    // What leaves: the client's request, or what the rules made of it.
    let method_was_head = method.eq_ignore_ascii_case("HEAD");
    let (method, url, req_headers) = match &ruled {
        Some(ruled) => (ruled.out.method.clone(), ruled.out.url.clone(), ruled.out.headers.clone()),
        None => (method, url, req_headers),
    };
    claim_identity(&mut record, identity.as_ref(), &url);
    for note in ctx.notes.iter() {
        record.note(note);
    }
    // The client speaks HTTP/2 or HTTP/3 and the site is spoken to over TLS. A site the rules
    // sent the request to without TLS (Map Remote to an http:// URL) cannot be: there is no
    // ALPN to agree on HTTP/2 by.
    let https = url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"));
    let version = if ruled.is_some() && !https {
        record.note(&format!(
            "the rules sent this request to an http:// URL: without TLS the site was asked in HTTP/1.1, which is all the upstream client \
             speaks there; the client was answered in {}, as it asked",
            match proto {
                StreamProto::H2 => "HTTP/2",
                StreamProto::H3 => "HTTP/3",
            }
        ));
        HttpVersion::H1
    } else {
        HttpVersion::H2
    };
    if let Some(note) = crate::upstream::not_forwarded_note(&req_headers, version) {
        record.note(&note);
    }

    let (tx, body) = match whole_request {
        // All of it is here: there is nothing more to take from the client.
        Some(whole) => (None, (!whole.is_empty()).then(|| crate::upstream::body_from(whole))),
        None if read_ahead.is_none() && recv.is_end_stream() => (None, None),
        None => {
            let (tx, rx) = mpsc::channel(4);
            (Some(tx), Some(channel_body(rx)))
        }
    };
    let body = match &shaper {
        Some(shaper) => {
            record.rules(&["throttle".to_string()]);
            record.note(&shaper.note);
            // A body taken no faster than the throttle lets it holds what has come of it
            // (its stream's window at most) for that long: not against the connection's
            // window, as for a body held at a breakpoint — the connection's other streams
            // go on meanwhile.
            if shaper.slows_uploads() {
                recv.park(true);
            }
            body.map(|body| shaper.upload(body))
        }
        None => body,
    };
    let mut upload = StreamUpload { recv, tx, pending: read_ahead, broken: false };
    let connect_to = ctx.chosen_for(&url);
    note_spoof(shared, &mut record, &url, connect_to);
    let url_for_note = connect_to.map(|_| url.clone());
    record.upstream_called();
    if !upload.active() {
        record.request_sent();
    }
    let hold_head = shaper.as_ref().filter(|shaper| !shaper.latency.is_zero()).map(|shaper| tokio::time::Instant::now() + shaper.latency);
    let allow_local = ctx.local_ok_for(&url);
    let upstream_request = UpstreamRequest {
        method,
        url,
        version,
        // The pseudo-headers are left out by the upstream client's side, not here.
        headers: req_headers,
        body,
        allow_local,
        connect_to,
        identity,
    };
    // HTTP/3 over QUIC where that is asked for and possible (only https:// goes over QUIC).
    let over_quic = proto == StreamProto::H3 && shared.h3_upstream == crate::H3Upstream::Quic && https;
    let send: Pin<Box<dyn Future<Output = Result<crate::upstream::UpstreamResponse, UpstreamError>> + Send + '_>> = match proto {
        StreamProto::H2 => Box::pin(shared.upstream.send(upstream_request)),
        StreamProto::H3 if over_quic => Box::pin(shared.upstream.send_quic(upstream_request)),
        // The client's HTTP/3 is not the site's to see: the site is offered what the
        // identity offers over TCP, and answers in what it chooses.
        StreamProto::H3 => Box::pin(shared.upstream.send_any_version(upstream_request)),
    };
    tokio::pin!(send);

    let answer = loop {
        tokio::select! {
            answer = &mut send => break Some(answer),
            _ = upload.step(&mut record), if upload.active() => {}
            why = out.cancelled() => {
                cut_off(&mut record, &why);
                break None;
            }
        }
    };
    let res = match answer {
        Some(Ok(res)) => res,
        // The client took the stream back, or its body broke off.
        None => {
            let _ = record.finish(Outcome::Incomplete);
            return;
        }
        Some(Err(_)) if upload.broken => {
            let _ = record.finish(Outcome::Incomplete);
            return;
        }
        Some(Err(UpstreamError::LocalTarget(why))) => {
            record.note("the proxy answered 403 Forbidden: the request was not sent anywhere");
            stream_text_response(&mut out, 403, &why);
            let _ = record.finish(Outcome::Failed(why));
            return;
        }
        Some(Err(e)) => {
            let error = e.to_string();
            record.note("the proxy answered 502 Bad Gateway: there is no response from the site");
            stream_text_response(&mut out, 502, &error);
            let _ = record.finish(Outcome::Failed(error));
            return;
        }
    };

    if over_quic {
        record.note(
            "the client spoke HTTP/3 to the proxy; the request went to the site over QUIC in HTTP/3 (--h3-upstream quic): by a plain QUIC client \
             (quinn, h3, rustls), without browser emulation",
        );
    } else if proto == StreamProto::H3 {
        record.note(&format!(
            "the client spoke HTTP/3 to the proxy; the request went to the site over TCP in {} (--h3-upstream {})",
            res.version.as_str(),
            match shared.h3_upstream {
                crate::H3Upstream::H2 => "h2",
                crate::H3Upstream::Quic => "quic, which takes https:// URLs only",
            }
        ));
    }
    // What the site said before its response (103 Early Hints) goes ahead of it, where the
    // client's stream can carry it.
    for (status, fields) in &res.informational {
        let shown: Vec<String> = fields.iter().map(|h| format!("{}: {}", h.name, String::from_utf8_lossy(&h.value))).collect();
        let what = format!("the site sent {status} {} before its response ({})", reason_phrase(*status), shown.join("; "));
        match out.send_informational(*status, for_stream_client(fields)) {
            Ok(()) => record.note(&format!("{what}: passed on to the client")),
            Err(e) => record.note(&format!("{what}: not passed on ({e})")),
        }
    }
    if let Some(note) = url_for_note.and_then(|url| ctx.chosen_note(&url, res.remote_addr)) {
        record.note(&note);
    }
    ctx.site_addr(&mut record, res.remote_addr);
    // The site's head goes on the record; what the rules make of it is what is delivered.
    let without_body = method_was_head || (100..200).contains(&res.status) || res.status == 204 || res.status == 304;
    let mut answer = crate::rules::apply::response(ruled.as_deref(), &mut record, res.status, &res.headers, without_body);
    for why in res.reordered.iter().chain(&res.notes) {
        record.note(why);
    }
    let res_trailers = res.trailers;
    let mut body = res.body;
    // A response body a rule wants to change (or a breakpoint, to show) is read whole
    // before anything of the response is delivered. The request body goes on meanwhile,
    // and the client is watched.
    let (mut whole, mut too_large) = (None, false);
    if answer.wants_body()
        && let Some(ruled) = ruled.as_deref()
    {
        let buffering = crate::rules::body::buffer_for_edit(body, crate::rules::body::EDIT_CAP);
        tokio::pin!(buffering);
        let read = loop {
            tokio::select! {
                read = &mut buffering => break Some(read),
                _ = upload.step(&mut record), if upload.active() => {}
                why = out.cancelled() => {
                    cut_off(&mut record, &why);
                    break None;
                }
            }
        };
        body = match read {
            None => {
                let _ = record.finish(Outcome::Incomplete);
                return;
            }
            Some(Buffered::Whole(all)) => {
                let _ = record.response_body(&all);
                record.response_done();
                let changed = crate::rules::apply::response_body(ruled, &mut record, &mut answer, &all, true);
                whole = Some(changed.unwrap_or(all));
                crate::upstream::body_from(Bytes::new())
            }
            // It goes on as it came, and is recorded as it passes: what was read first,
            // then the rest.
            Some(Buffered::TooLarge { head, rest }) => {
                too_large = true;
                crate::rules::apply::body_too_large(ruled, &mut record, Where::Response);
                Box::pin(futures_util::stream::iter([Ok(Bytes::from(head))]).chain(rest))
            }
            Some(Buffered::Broken { head, error }) => {
                too_large = true;
                crate::rules::apply::body_broke_off(ruled, &mut record, Where::Response);
                Box::pin(futures_util::stream::iter([Ok(Bytes::from(head)), Err(error)]))
            }
        };
    }
    // A breakpoint holds the response here: the client has nothing of it, not its head.
    // Its request body goes on to the site meanwhile, and its stream is watched.
    if let Some(ruled) = ruled.as_deref() {
        let held_body = match &whole {
            Some(whole) => HeldBody::Whole(whole),
            None if too_large => HeldBody::TooLarge,
            None => HeldBody::None,
        };
        if let Some(holding) = crate::rules::apply::hold_response(ruled, &mut record, &mut answer, held_body) {
            let waiting = shared.holds.hold_as(holding);
            tokio::pin!(waiting);
            let decision = loop {
                tokio::select! {
                    decision = &mut waiting => break Some(decision),
                    _ = upload.step(&mut record), if upload.active() => {}
                    why = out.cancelled() => {
                        cut_off(&mut record, &why);
                        break None;
                    }
                }
            };
            // Ended here, the client gets no answer: its stream is reset.
            if let Err(ended) = crate::rules::apply::response_released(shared, &mut record, &mut answer, decision, &mut whole, too_large, true) {
                out.reset(Reset::Cancel);
                let _ = record.finish(ended.outcome());
                return;
            }
        }
    }
    let whole_response = whole.is_some();
    if let Some(whole) = whole {
        body = crate::upstream::body_from(whole);
    }
    // The throttle's latency: the client's stream is watched while it passes.
    if let Some(at) = hold_head {
        let waiting = tokio::time::sleep_until(at);
        tokio::pin!(waiting);
        let cut = loop {
            tokio::select! {
                () = &mut waiting => break false,
                _ = upload.step(&mut record), if upload.active() => {}
                why = out.cancelled() => {
                    cut_off(&mut record, &why);
                    break true;
                }
            }
        };
        if cut {
            let _ = record.finish(Outcome::Incomplete);
            return;
        }
    }
    if let Some(shaper) = &shaper {
        body = shaper.download(body);
    }
    if out.send_head(answer.status, for_stream_client(&answer.headers), false).is_err() {
        let _ = record.finish(Outcome::Incomplete);
        return;
    }

    // `sending`: something is queued that the client's windows have not let out yet.
    let (mut sending, mut body_done, mut ended) = (true, false, false);
    let outcome = loop {
        if !sending && ended {
            break Outcome::Complete;
        }
        if !sending && body_done {
            // The stream ends with the site's trailers when it sent some (gRPC's status).
            let trailers = take_trailers(&res_trailers);
            let fields = for_stream_client(&trailers);
            let queued = if fields.is_empty() { out.send_data(Bytes::new(), true) } else { out.send_trailers(fields) };
            record.response_trailers(trailers);
            if queued.is_err() {
                break Outcome::Incomplete;
            }
            (sending, ended) = (true, true);
        }
        tokio::select! {
            // As much as the client's windows allow, the rest when they open further.
            written = out.sent(), if sending => match written {
                Ok(()) => sending = false,
                // The client reset the stream or its connection is gone.
                Err(why) => {
                    cut_off(&mut record, &why);
                    break Outcome::Incomplete;
                }
            },
            why = out.cancelled(), if !sending => {
                cut_off(&mut record, &why);
                break Outcome::Incomplete;
            }
            // One piece at a time: a slow client slows the site down instead of filling memory.
            piece = body.next(), if !sending && !body_done => match piece {
                Some(Ok(piece)) => {
                    // (A body that was read whole is on the record already, as it came.)
                    if !whole_response {
                        let _ = record.response_body(&piece);
                    }
                    if !piece.is_empty() {
                        if out.send_data(piece, false).is_err() {
                            break Outcome::Incomplete;
                        }
                        sending = true;
                    }
                }
                Some(Err(e)) => {
                    out.reset(Reset::Internal);
                    break Outcome::Failed(format!("the response body broke off: {e}"));
                }
                None => {
                    body_done = true;
                    record.response_done();
                }
            },
            _ = upload.step(&mut record), if upload.active() => {}
        }
    };
    // A response that is whole does not make the exchange whole: the request may not be.
    let mut outcome = outcome;
    if outcome == Outcome::Complete && !upload.recv.is_end_stream() && upload.recv.is_received() {
        // The client had sent all of it and the site answered without taking it all: what
        // was still held here belongs in the record like the rest. Nothing is waited for.
        while let Some(Ok(piece)) = upload.recv.data().await {
            let _ = record.request_body(&piece);
        }
        if upload.recv.is_end_stream() {
            note_request_trailers(&mut record, upload.recv.trailers());
            record.note(
                "the response ended before the request body had been passed on to the site in full: the site answered without waiting for it. \
                 The request body recorded is all the client sent, which is more than the site took",
            );
        }
    }
    if outcome == Outcome::Complete && !upload.recv.is_end_stream() {
        record.note(
            "the response ended before the request body had been sent in full: the site answered without waiting for it. \
             What is recorded of the request body is what had passed until then",
        );
        outcome = Outcome::Incomplete;
    }
    let _ = record.finish(outcome);
}

/// What of `piece` fits under a declared body `length` when `sent` bytes went before it,
/// and whether the piece ran past it. Without a length all of it fits.
fn within_length(piece: &[u8], length: Option<u64>, sent: u64) -> (&[u8], bool) {
    match length {
        Some(length) if sent + piece.len() as u64 > length => (&piece[..usize::try_from(length.saturating_sub(sent)).unwrap_or(0).min(piece.len())], true),
        _ => (piece, false),
    }
}

/// Binds a listener, saying which address failed when it does.
pub(crate) async fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::bind(addr).await.map_err(|e| io::Error::new(e.kind(), format!("cannot listen on {addr}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The HTTP/1 writer sends no more of a body than the head declared: a piece that runs
    /// past it is cut where the length ends, and said to have run past.
    #[test]
    fn no_more_body_is_written_than_was_declared() {
        assert_eq!(within_length(b"0123456789", Some(2), 0), (&b"01"[..], true));
        assert_eq!(within_length(b"0123456789", Some(10), 0), (&b"0123456789"[..], false));
        assert_eq!(within_length(b"456789", Some(6), 2), (&b"4567"[..], true));
        assert_eq!(within_length(b"89", Some(10), 8), (&b"89"[..], false));
        assert_eq!(within_length(b"x", Some(10), 10), (&b""[..], true));
        assert_eq!(within_length(b"anything", None, 1 << 40), (&b"anything"[..], false));
    }
}
