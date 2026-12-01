//! The core of Geist: everything but the interface.

pub mod access;
#[cfg(test)]
mod access_tests;
pub mod api;
pub mod autosave;
pub mod bridge;
pub mod browser;
pub mod ca;
pub mod caserve;
mod connstore;
pub mod control;
pub mod curl;
pub mod fdlimit;
pub mod files;
mod h2_inbound;
pub mod har;
mod h2srv;
pub mod http1;
mod listener;
pub mod marks;
mod mirror;
pub mod process;
pub mod qr;
pub mod quic;
pub mod render;
pub mod replay;
pub mod replica;
pub mod reverse;
pub mod rules;
pub mod session;
mod socks5;
pub mod spoof;
pub mod sysproxy;
pub mod throttle;
mod tls;
pub mod trust;
pub mod upstream;
pub mod wg;
pub mod ws;

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub use ca::{Ca, default_config_dir};

use listener::{Shared, Tasks};
use session::Session;
use upstream::{Upstream, UpstreamConfig};

/// How the proxy learns which HTTP versions a site speaks before it answers the client's
/// TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// One TLS handshake of the proxy's own to the site, once per host and run. The site
    /// sees a ClientHello that is not a browser's.
    Rustls,
    /// No probe: the client is offered what it asked for and the site is spoken to in the
    /// version the client then uses. A site that does not speak it is a recorded error.
    Off,
}

/// Where the control socket goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// No control socket.
    Off,
    /// `geist-<http port>.sock`, the port being the one actually bound, in a directory
    /// only this user can enter ([`control::default_control_path`]: `$TMPDIR`, else the
    /// configuration directory).
    PerPort,
    At(PathBuf),
}

/// How long an idle client connection is kept: before its first request and between
/// requests; on HTTP/2, while it has no open stream (then it is closed with GOAWAY).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a client may take to finish a request head once it has started one; on HTTP/2,
/// a header block (HEADERS and its CONTINUATIONs).
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a handshake may take: the client's SOCKS5 handshake and HTTP/2 preface, and,
/// towards a site, the TLS handshake and the response head of an upgrade (WebSocket).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How many client connections are served at once, both ports together. Further ones wait
/// in the listen queue until one ends.
pub const MAX_CONNECTIONS: usize = 512;
/// How many streams one HTTP/2 client connection may have open at once.
pub const MAX_H2_STREAMS: u32 = 256;

/// What a client may take of the proxy's time and attention. The defaults are the
/// constants above; tests shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub idle: Duration,
    pub head: Duration,
    pub handshake: Duration,
    pub max_connections: usize,
    pub max_h2_streams: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            idle: IDLE_TIMEOUT,
            head: HEAD_TIMEOUT,
            handshake: HANDSHAKE_TIMEOUT,
            max_connections: MAX_CONNECTIONS,
            max_h2_streams: MAX_H2_STREAMS,
        }
    }
}

/// Whether clients may be taken to this machine's own services: targets on loopback,
/// link-local and unspecified addresses (after name resolution).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocalTargets {
    /// Only for clients that are on this machine themselves. A client that arrives over
    /// the network (`--lan`) is refused such targets: the proxy must not be its way into
    /// what listens on 127.0.0.1 here.
    #[default]
    FromLoopbackOnly,
    /// For every client (`--allow-local-targets`).
    Always,
    /// For no client.
    Never,
}

pub struct Config {
    /// The HTTP proxy port.
    pub listen: SocketAddr,
    pub socks: Option<SocketAddr>,
    pub ca_dir: PathBuf,
    /// Must not hold a session yet.
    pub session_dir: PathBuf,
    pub upstream: UpstreamConfig,
    /// Hosts never intercepted: exact names or `*.suffix`.
    pub passthrough: Vec<String>,
    /// When not empty, only these hosts are intercepted.
    pub focus: Vec<String>,
    pub probe: Probe,
    pub control: Control,
    pub limits: Limits,
    pub local_targets: LocalTargets,
    /// The Data API: a read-only HTTP interface to this run's session, see [`api`]. `None`
    /// for none. The address must be a loopback one; any other is refused at start.
    pub api: Option<SocketAddr>,
    /// The bridge to the Chrome extension: a WebSocket on a port of its own, see
    /// [`bridge`]. `None` for none. The address must be a loopback one; any other is
    /// refused at start.
    pub bridge: Option<bridge::Options>,
    /// The rule file ([`rules::file`]): read at the start, written when rules are set.
    /// `None`: `rules.json` in the configuration directory ([`Config::ca_dir`]). A file
    /// that is not there is no rules; one that cannot be read as rules stops the start.
    pub rules: Option<PathBuf>,
    /// How long a breakpoint holds an exchange nobody answers before it goes on as it is.
    /// `None`: [`rules::BREAKPOINT_TIMEOUT`].
    pub breakpoint_timeout: Option<Duration>,
    /// WireGuard capture ([`wg`]): a UDP port devices join as WireGuard peers, all their
    /// traffic then arriving here. `None` for none (it can still be switched on later,
    /// through the control socket's `wireguard` `on`). Unlike the other ports this one may
    /// be on the network — a phone cannot reach a loopback address — and whoever opens it
    /// there says so first ([`wg::network_warning`]).
    pub wireguard: Option<wg::WgConfig>,
    /// HTTP/3 ([`quic`]): where QUIC is read, and how HTTP/3 requests go to sites.
    pub quic: QuicConfig,
    /// The proxy's own sessions: whether this run's is one of them (it is then marked), and
    /// how many of the old ones are kept ([`autosave`]). The default marks nothing and
    /// removes nothing.
    pub auto_save: autosave::AutoSave,
    /// `--mirror DIR`: every file of the session written into `DIR/<session name>` as well
    /// ([`replica`]). `None` for none.
    pub mirror: Option<replica::Mirror>,
    /// Reverse proxies (`--reverse LISTEN=TARGET`): listeners whose every request goes to one
    /// target ([`reverse`]).
    pub reverse: Vec<reverse::Reverse>,
    /// Port forwards (`--forward LISTEN=HOST:PORT`): listeners whose connections are passed
    /// through to one destination, unread ([`reverse`]).
    pub forward: Vec<reverse::Forward>,
    /// `--allow CIDR`: the only clients from the network every TCP listener serves; empty
    /// for all of them ([`access`]). Clients on this machine and WireGuard devices are
    /// always served.
    pub allow: Vec<access::Cidr>,
}

/// Where the proxy reads QUIC, and how the HTTP/3 requests it reads there go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicConfig {
    /// `--h3`: a UDP port of this machine that QUIC is read on, for a browser the proxy
    /// launched (its resolver rule sends every host there). Loopback only: any other address
    /// is refused at start. `None` for none.
    pub listen: Option<SocketAddr>,
    /// The UDP ports of a WireGuard device's traffic that are read as QUIC: `[443]`.
    /// Datagrams to any other port are forwarded untouched, as before.
    pub ports: Vec<u16>,
    /// How the HTTP/3 requests read go to sites (`--h3-upstream`).
    pub upstream: H3Upstream,
}

impl Default for QuicConfig {
    fn default() -> Self {
        QuicConfig { listen: None, ports: vec![443], upstream: H3Upstream::default() }
    }
}

/// How HTTP/3 requests go to sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum H3Upstream {
    /// Over TCP, as the client's identity there (the stand-in for it: a QUIC hello is not
    /// the one the client sends over TCP), in HTTP/2 where the site speaks it: what a site
    /// sees is a browser's (`--h3-upstream h2`).
    #[default]
    H2,
    /// Over QUIC, by a plain `quinn` + `h3` client with rustls: no browser's fingerprint,
    /// and every such exchange says so (`plain-quic`; `--h3-upstream quic`).
    Quic,
}

pub struct Proxy;

impl Proxy {
    /// Binds the listeners, opens the session and starts serving. Must be called from
    /// inside a tokio runtime. The rules are those of [`Config::rules`], or of `rules.json`
    /// in the configuration directory, when there is one.
    pub async fn start(cfg: Config) -> io::Result<RunningProxy> {
        // The limit on open files, raised before anything is opened, and what can be served
        // at once under it: the caps are lowered to fit rather than run out ([`fdlimit`]).
        let budget = fdlimit::budget(fdlimit::raise(), cfg.limits.max_connections);
        let limits = Limits { max_connections: budget.connections, ..cfg.limits };
        // The rules first of all: with a rule that cannot be applied the proxy does not
        // start, rather than run without a rule somebody relies on.
        let rules_file = cfg.rules.clone().unwrap_or_else(|| cfg.ca_dir.join(rules::file::FILE_NAME));
        let active = match rules::Rules::load(&rules_file) {
            Ok(found) => rules::Active::compile(found).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", rules_file.display()))),
            // No file is no rules; it is written when rules are set.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(rules::Active::default()),
            Err(e) => Err(e),
        }
        .map_err(|e| io::Error::new(e.kind(), format!("the rule file cannot be used ({e}); the proxy does not start with rules it cannot apply")))?;
        // Everything that can be wrong with the configuration first: a start that fails
        // leaves no empty session behind.
        // The proxy dials through the upstream proxy itself as well (ALPN probe, tunnels,
        // upgrades), and can only do that through these two kinds: better refused now than
        // found out one failed tunnel at a time.
        if let Some(addr) = cfg.api {
            api::check_loopback(addr)?;
        }
        if let Some(options) = &cfg.bridge {
            bridge::check_loopback(options.addr)?;
        }
        if let Some(addr) = cfg.quic.listen
            && !addr.ip().is_loopback()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--h3 {addr}: the HTTP/3 listener is for a browser on this machine and listens on loopback only (127.0.0.1:PORT)"),
            ));
        }
        // A session the proxy marks as its own is one of its sessions directory; a mirror may
        // neither hold the session nor be held by it.
        if cfg.auto_save.own && cfg.session_dir.parent() != Some(cfg.auto_save.dir.as_path()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the session {} is to be marked as one of the proxy's own and is not directly in its sessions directory {}",
                    cfg.session_dir.display(),
                    cfg.auto_save.dir.display()
                ),
            ));
        }
        if let Some(mirror) = &cfg.mirror {
            replica::check(&cfg.session_dir, mirror).map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, format!("--mirror {}: {why}", mirror.dir.display())))?;
        }
        if let Some(url) = &cfg.upstream.proxy {
            tls::check_upstream_proxy(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            if cfg.quic.upstream == H3Upstream::Quic {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--h3-upstream quic and --upstream-proxy do not go together: QUIC cannot go through an HTTP or SOCKS5 proxy",
                ));
            }
        }
        let upstream = Upstream::new(&cfg.upstream).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        // The `dns` rules, for every path that resolves a name: from the start, so that what
        // the reverse proxies and forwards are sent to is judged by them as well.
        upstream.resolver().set(active.dns().to_vec());
        // A CA that is there is loaded now (one that cannot be used is a reason not to
        // start); one that is not is made last, when nothing else can fail any more: a start
        // that fails leaves no CA behind for a proxy that never ran.
        let found = if Ca::exists(&cfg.ca_dir) || cfg.ca_dir.join("ca.pem").is_file() { Some(Ca::load_or_create(&cfg.ca_dir)?) } else { None };
        let http = listener::bind(cfg.listen).await?;
        let http_addr = http.local_addr()?;
        let socks = match cfg.socks {
            Some(addr) => Some(listener::bind(addr).await?),
            None => None,
        };
        let socks_addr = socks.as_ref().map(|l| l.local_addr()).transpose()?;
        // The reverse proxies and port forwards, each on its own port.
        let mut reverse_listeners = Vec::new();
        for spec in &cfg.reverse {
            let listener = listener::bind(spec.listen).await?;
            reverse_listeners.push((Arc::new(reverse::Listening { addr: listener.local_addr()?, spec: spec.clone() }), listener));
        }
        let mut forward_listeners = Vec::new();
        for spec in &cfg.forward {
            let listener = listener::bind(spec.listen).await?;
            forward_listeners.push((Arc::new(reverse::Forwarding { addr: listener.local_addr()?, spec: spec.clone() }), listener));
        }
        let api = cfg.api.map(api::bind).transpose()?;
        let h3 = match cfg.quic.listen {
            Some(addr) => Some(std::net::UdpSocket::bind(addr).map_err(|e| io::Error::new(e.kind(), format!("cannot listen on {addr} (UDP, --h3): {e}")))?),
            None => None,
        };
        // The bridge's port, and the token an extension pairs with: made now when there is
        // none, so that it can be read out and pasted before the first exchange.
        let bridge = match cfg.bridge {
            Some(options) => {
                let listener = bridge::bind(&options).await?;
                let token = bridge::load_or_create_token(&cfg.ca_dir)?;
                let bridge = bridge::Bridge::new(&listener, options, &cfg.ca_dir, http_addr, token)?;
                Some((listener, Arc::new(bridge)))
            }
            None => None,
        };
        let (bridge_listener, bridge) = bridge.unzip();
        // None of them is sent to the proxy itself: a target at one of its own ports on this
        // machine (by address, by `localhost`, by what its name resolves to) would send every
        // request round and round.
        let ports: Vec<u16> = [Some(http_addr), socks_addr, api.as_ref().map(|api| api.addr()), bridge.as_ref().map(|bridge| bridge.addr())]
            .into_iter()
            .flatten()
            .chain(reverse_listeners.iter().map(|(listening, _)| listening.addr))
            .chain(forward_listeners.iter().map(|(forwarding, _)| forwarding.addr))
            .map(|addr| addr.port())
            .collect();
        let targets = reverse_listeners
            .iter()
            .map(|(listening, _)| (format!("--reverse {}={}", listening.addr, listening.spec.target.url()), listening.spec.target.host.clone(), listening.spec.target.port))
            .chain(forward_listeners.iter().map(|(forwarding, _)| (format!("--forward {}={}", forwarding.addr, forwarding.spec.target()), forwarding.spec.host.clone(), forwarding.spec.port)));
        for (said, host, port) in targets.collect::<Vec<_>>() {
            if reverse::is_own_listener(upstream.resolver(), &host, port, &ports, cfg.upstream.connect_timeout).await {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{said}: the target is the proxy itself (one of its own listeners, port {port}, on this machine): every request would come back to it"),
                ));
            }
        }
        let control = match &cfg.control {
            Control::Off => None,
            Control::PerPort => {
                let path = control::default_control_path(http_addr.port());
                // The configuration directory, when that is where it goes, may not be there yet.
                if let Some(dir) = path.parent().filter(|dir| !dir.exists()) {
                    std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700).create(dir)?;
                }
                Some(path)
            }
            Control::At(path) => Some(path.clone()),
        };
        let control_listener = control.as_deref().map(control::bind).transpose()?;
        // The WireGuard state is read (or made, with the server's key, when there is none
        // yet) and its port bound: the last thing that listens.
        let wireguard = match &cfg.wireguard {
            Some(wireguard) => {
                let bound = async {
                    // What would be put in every profile is looked at before anything listens.
                    if let Some(host) = &wireguard.host {
                        wg::check_endpoint_host(host).map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, format!("the WireGuard host: {why}")))?;
                    }
                    wg::Endpoint::bind(wireguard, wg::Peers::load(&wireguard.state)?).await
                };
                match bound.await {
                    Ok(endpoint) => Some(endpoint),
                    Err(e) => {
                        if let Some(path) = &control {
                            let _ = std::fs::remove_file(path);
                        }
                        return Err(e);
                    }
                }
            }
            None => None,
        };
        let undo_control = || {
            if let Some(path) = &control {
                let _ = std::fs::remove_file(path);
            }
        };
        let existed = cfg.session_dir.exists();
        let session = match Session::create(&cfg.session_dir) {
            Ok(session) => session,
            Err(e) => {
                undo_control();
                return Err(e);
            }
        };
        // The session that was just begun holds nothing: it is taken away again.
        let undo_session = |session: Arc<Session>| {
            undo_control();
            let dir = session.dir().to_path_buf();
            drop(session);
            let _ = std::fs::remove_file(dir.join(autosave::MARKER));
            let _ = std::fs::remove_file(dir.join("index.jsonl"));
            let _ = std::fs::remove_dir(dir.join(connstore::CONN_DIR));
            let _ = std::fs::remove_dir(dir.join(connstore::TEXT_DIR));
            let _ = std::fs::remove_dir(dir.join("raw"));
            let _ = std::fs::remove_dir(dir.join("http"));
            if !existed {
                let _ = std::fs::remove_dir(&dir);
            }
        };
        let ca = match found.map_or_else(|| Ca::load_or_create(&cfg.ca_dir), Ok) {
            Ok(ca) => ca,
            Err(e) => {
                undo_session(session);
                return Err(e);
            }
        };
        // The proxy's own session says so, and is held as in use for as long as it runs.
        let marker = match cfg.auto_save.own.then(|| autosave::mark(session.dir(), &render::index_time(session.now()))).transpose() {
            Ok(marker) => marker,
            Err(e) => {
                undo_session(session);
                return Err(io::Error::new(e.kind(), format!("the session's marker ({}): {e}", autosave::MARKER)));
            }
        };
        // From here on every file written into the session is copied as well.
        let replica = cfg.mirror.as_ref().and_then(|mirror| replica::start(&session, mirror));

        let alpn = upstream.alpn();
        let holds = rules::Holds::new(session.clone(), cfg.breakpoint_timeout.unwrap_or(rules::BREAKPOINT_TIMEOUT));
        let shared = Arc::new(Shared {
            session,
            upstream,
            ca,
            passthrough: cfg.passthrough,
            focus: cfg.focus,
            probe: cfg.probe,
            alpn,
            upstream_proxy: cfg.upstream.proxy.clone(),
            extra_roots_pem: cfg.upstream.extra_roots_pem.clone(),
            connect_timeout: cfg.upstream.connect_timeout,
            limits,
            budget,
            local_targets: cfg.local_targets,
            connections: Arc::new(tokio::sync::Semaphore::new(limits.max_connections.max(1))),
            tasks: Tasks::new(),
            http_addr,
            socks_addr,
            control,
            config_dir: cfg.ca_dir.clone(),
            stopped: tokio::sync::watch::channel(false).0,
            stopping: tokio::sync::Mutex::new(()),
            api: std::sync::Mutex::new(None),
            rules: std::sync::RwLock::new(Arc::new(active)),
            rules_file,
            rules_setting: std::sync::Mutex::new(()),
            holds,
            bridge,
            wireguard: std::sync::Mutex::new(None),
            wireguard_state: cfg.wireguard.as_ref().map_or_else(|| cfg.ca_dir.join(wg::STATE_FILE), |wireguard| wireguard.state.clone()),
            quic: std::sync::Mutex::new(None),
            quic_ports: cfg.quic.ports.clone(),
            h3_upstream: cfg.quic.upstream,
            browser: std::sync::Mutex::new(None),
            instance: browser::new_instance(),
            shares: Arc::default(),
            throttles: throttle::Hosts::default(),
            auto_save: cfg.auto_save.clone(),
            auto_save_marker: marker,
            auto_saved: std::sync::Mutex::new(autosave::Tally::default()),
            auto_save_start: tokio::sync::watch::channel(None).0,
            replica,
            reverse: reverse_listeners.iter().map(|(listening, _)| listening.clone()).collect(),
            forward: forward_listeners.iter().map(|(forwarding, _)| forwarding.clone()).collect(),
            allow: cfg.allow.clone(),
            refused: access::Refusals::default(),
            #[cfg(test)]
            seen_as: std::sync::Mutex::new(None),
        });
        // Last, when the session is there to be read: it serves that one directory.
        let api_addr = match api {
            Some(bound) => {
                let options = api::Options { head_timeout: cfg.limits.head.min(api::HEAD_TIMEOUT), ..api::Options::default() };
                let server = bound.serve(vec![shared.session.dir().to_path_buf()], options)?;
                let addr = server.addr();
                *shared.api.lock().unwrap_or_else(|e| e.into_inner()) = Some(server);
                Some(addr)
            }
            None => None,
        };
        listener::spawn_listeners(http, socks, shared.clone());
        for (listening, bound) in reverse_listeners {
            listener::spawn_accepting(bound, shared.clone(), move |tcp, peer, shared| reverse::serve_reverse(tcp, peer, listening.clone(), shared));
        }
        for (forwarding, bound) in forward_listeners {
            listener::spawn_accepting(bound, shared.clone(), move |tcp, peer, shared| reverse::serve_forward(tcp, peer, forwarding.clone(), shared));
        }
        if let Some(socket) = h3 {
            quic::QuicSide::of(&shared).ok_or_else(|| io::Error::other("the QUIC side could not be started"))?.listen(socket)?;
        }
        if let Some(listener) = bridge_listener {
            bridge::spawn(listener, shared.clone());
        }
        if let Some(listener) = control_listener {
            control::spawn(listener, shared.clone());
        }
        if let Some(endpoint) = wireguard {
            let host = cfg.wireguard.as_ref().and_then(|wireguard| wireguard.host.clone());
            let stack = Arc::new(wg::Stack::start(endpoint, shared.clone(), host));
            *shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()) = Some(stack);
        }
        // The limits, once now — beside the listeners, which serve meanwhile: what goes is
        // said in the index, and by `run` — and then while the proxy runs.
        if shared.auto_save.limited() {
            autosave::spawn(&shared);
        }
        Ok(RunningProxy { shared, api_addr })
    }
}

/// Stops a proxy: the listeners are closed, every connection is ended (an exchange in
/// flight is thereby written as incomplete), the control socket is removed. Whoever calls
/// second waits for the first to be done.
pub(crate) async fn shutdown(shared: &Arc<Shared>) {
    shutdown_then(shared, async {}).await;
}

/// [`shutdown`], with `last` run once everything has stopped and before anybody waiting
/// for the stop is told: the `stop` command answers there, so that its answer means
/// "stopped" and is on its way before a `run` that waits for the stop lets the process end.
pub(crate) async fn shutdown_then(shared: &Arc<Shared>, last: impl Future<Output = ()>) {
    let _one_at_a_time = shared.stopping.lock().await;
    if *shared.stopped.borrow() {
        return last.await;
    }
    // What breakpoints hold goes on as it is, and nothing is held from here on: said
    // first, so that the index has the end of every hold. Nothing waits for a held
    // exchange — the tasks are ended below, held or not.
    shared.holds.release_all();
    // The browser the proxy launched reaches nothing without it: quit in order (SIGTERM,
    // then what is left of it), before its connections are ended below.
    browser::quit_on_stop(shared).await;
    // QUIC connections are told first, with an application close, while everything they
    // reach their clients through (a device's tunnel, the listener's socket) is there: a
    // client is told that, not a reset of its streams by the tasks that end below.
    let quic = shared.quic.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(quic) = &quic {
        quic.close().await;
    }
    // The peers' connections end with a reset alone: what the tasks let go of below is reset
    // at once, not closed in order (a FIN would tell a device that a response, or a tunnel,
    // had ended as it should).
    if let Some(wireguard) = shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        wireguard.stopping();
    }
    shared.tasks.shutdown().await;
    // The peers' connections are let go of by now; what is left of them is reset, so that
    // a device learns at once that the proxy is gone.
    let wireguard = shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(wireguard) = wireguard {
        wireguard.stop().await;
    }
    let api = shared.api.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(api) = api {
        api.stop().await;
    }
    // The endpoint goes with the last of its holders.
    drop(shared.quic.lock().unwrap_or_else(|e| e.into_inner()).take());
    drop(quic);
    // Everything is written now: the mirror's last sweep makes its copy whole.
    if let Some(replica) = shared.replica.clone() {
        let _ = tokio::task::spawn_blocking(move || replica.finish(replica::FINISH_WITHIN)).await;
    }
    if let Some(path) = &shared.control {
        let _ = std::fs::remove_file(path);
    }
    last.await;
    shared.stopped.send_replace(true);
}

/// A proxy that is serving.
pub struct RunningProxy {
    shared: Arc<Shared>,
    api_addr: Option<SocketAddr>,
}

impl RunningProxy {
    pub fn http_addr(&self) -> SocketAddr {
        self.shared.http_addr
    }

    pub fn socks_addr(&self) -> Option<SocketAddr> {
        self.shared.socks_addr
    }

    /// Where the Data API listens, when it was asked for.
    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api_addr
    }

    /// Where the `--h3` listener is, when it was asked for.
    pub fn h3_addr(&self) -> Option<SocketAddr> {
        self.shared.quic.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|quic| quic.listen_addr())
    }

    /// Where the bridge to the Chrome extension listens, when it was asked for.
    pub fn bridge_addr(&self) -> Option<SocketAddr> {
        self.shared.bridge.as_ref().map(|bridge| bridge.addr())
    }

    /// The WireGuard endpoint and the stack behind it, when they were asked for: where it
    /// listens, the peers, the counters.
    pub fn wireguard(&self) -> Option<Arc<wg::Stack>> {
        self.shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.shared.session
    }

    /// What this run serves at once under its limit on open files ([`fdlimit::budget`]).
    pub fn budget(&self) -> fdlimit::Budget {
        self.shared.budget
    }

    /// The old sessions the auto-save limits removed when the proxy started, the oldest
    /// first ([`autosave`]), once that first pass is done: it runs beside the listeners,
    /// which serve meanwhile. Nothing without limits, or when the proxy stops first. Those
    /// removed later are said in the index.
    pub async fn removed_at_start(&self) -> Vec<autosave::Removed> {
        if !self.shared.auto_save.limited() {
            return Vec::new();
        }
        let (mut done, mut stopped) = (self.shared.auto_save_start.subscribe(), self.shared.stopped.subscribe());
        tokio::select! {
            removed = done.wait_for(Option::is_some) => removed.ok().and_then(|removed| removed.clone()).unwrap_or_default(),
            _ = stopped.wait_for(|stopped| *stopped) => Vec::new(),
        }
    }

    /// The client certificates (`--client-cert`): each one's host pattern, and what the
    /// record calls it (`CN=client.test (/path/cert.pem)`).
    pub fn client_certs(&self) -> Vec<(String, String)> {
        self.shared.upstream.client_certs()
    }

    /// Where the reverse proxies listen, in the order they were given ([`Config::reverse`]).
    pub fn reverse_addrs(&self) -> Vec<SocketAddr> {
        self.shared.reverse.iter().map(|listening| listening.addr).collect()
    }

    /// Where the port forwards listen, in the order they were given ([`Config::forward`]).
    pub fn forward_addrs(&self) -> Vec<SocketAddr> {
        self.shared.forward.iter().map(|forwarding| forwarding.addr).collect()
    }

    /// Where the session is mirrored to (`--mirror`), when it is ([`replica`]).
    pub fn mirror_to(&self) -> Option<&Path> {
        self.shared.replica.as_ref().map(|replica| replica.to())
    }

    /// Where the control socket is, when there is one.
    pub fn control_path(&self) -> Option<&Path> {
        self.shared.control.as_deref()
    }

    /// Which identity requests to sites get, e.g. `profile:chrome_149`.
    pub fn upstream_label(&self) -> &str {
        self.shared.upstream.label()
    }

    /// The certificate authority clients must trust.
    pub fn ca(&self) -> &Ca {
        &self.shared.ca
    }

    /// Sends a request of the proxy's own making, as `identity`, and records it as an
    /// exchange whose `client` is `compose`. Returns the exchange's number once it has
    /// begun; the answer is in the session when it has come. See [`replay`].
    pub async fn compose(&self, request: replay::ComposeRequest, identity: replay::ReplayIdentity) -> io::Result<u64> {
        replay::compose(&self.shared, request, identity, "compose", None).await
    }

    /// Sends the request of exchange `seq` of this run's session again: `count` times
    /// (at most [`replay::REPEAT_MAX`]), at most `concurrency` in flight at once (at most
    /// [`replay::REPEAT_CONCURRENCY_MAX`]), `delay` between one start and the next, each as
    /// the client that sent it. Returns the new exchanges' numbers once the last has begun.
    pub async fn repeat(&self, seq: u64, count: u32, concurrency: u32, delay: Duration) -> io::Result<Vec<u64>> {
        replay::repeat(&self.shared, seq, count, concurrency, delay).await
    }

    /// The rule set in force.
    pub fn rules(&self) -> rules::Rules {
        self.shared.rules().rules().clone()
    }

    /// Replaces the rule set: every rule is checked first, and when one is wrong nothing
    /// changes and the error names it. Otherwise the rule file is written and the new set
    /// is in force for every request that begins from now on; one in flight finishes under
    /// the rules it began with.
    pub fn set_rules(&self, rules: rules::Rules) -> Result<(), String> {
        self.shared.set_rules(rules)
    }

    /// The exchanges that breakpoints hold now, the one held longest first.
    pub fn held(&self) -> Vec<rules::Held> {
        self.shared.holds.list()
    }

    /// Lets held exchange `id` go on, with `edit` when one is given. The error says why
    /// not: nothing is held under that id, or the edit cannot be made (the exchange then
    /// stays held).
    pub fn resume_held(&self, id: u64, edit: Option<rules::Edit>) -> Result<(), String> {
        self.shared.holds.resume_checked(id, edit)
    }

    /// Ends held exchange `id`. False when nothing is held under that id.
    pub fn abort_held(&self, id: u64) -> bool {
        self.shared.holds.abort(id)
    }

    /// Where the rule set is kept.
    pub fn rules_file(&self) -> &Path {
        &self.shared.rules_file
    }

    /// Returns once the proxy has stopped, whoever stopped it (`stop`, or the `stop`
    /// command on the control socket).
    pub async fn stopped(&self) {
        control::until_stopped(&mut self.shared.stopped.subscribe()).await;
    }

    /// Closes the listeners and ends every connection; exchanges in flight are written as
    /// incomplete; the control socket is removed.
    pub async fn stop(self) {
        shutdown(&self.shared).await;
    }
}

impl Drop for RunningProxy {
    /// A proxy let go of without `stop` still closes its listeners and ends its
    /// connections; it just cannot wait for them.
    fn drop(&mut self) {
        if *self.shared.stopped.borrow() {
            return;
        }
        browser::terminate_on_drop(&self.shared);
        if let Some(quic) = self.shared.quic.lock().unwrap_or_else(|e| e.into_inner()).take() {
            quic.abort();
        }
        let wireguard = self.shared.wireguard.lock().unwrap_or_else(|e| e.into_inner()).take();
        // As in a stop: no connection of a peer's that the tasks let go of is closed in order.
        if let Some(wireguard) = &wireguard {
            wireguard.stopping();
        }
        self.shared.tasks.abort();
        if let Some(wireguard) = wireguard {
            wireguard.abort();
        }
        // Dropping the server ends it.
        self.shared.api.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(replica) = &self.shared.replica {
            replica.abandon();
        }
        if let Some(path) = &self.shared.control {
            let _ = std::fs::remove_file(path);
        }
        self.shared.stopped.send_replace(true);
    }
}
