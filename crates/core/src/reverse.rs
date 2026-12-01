//! A reverse proxy and port forwarding: listeners of their own that send what comes to them
//! to one fixed destination.
//!
//! **A reverse proxy** (`run --reverse LISTEN=TARGET`, e.g.
//! `127.0.0.1:8443=https://api.shop.example`) takes HTTP from clients that do not know there
//! is a proxy — they talk to it as to the site — and sends every request to its target, on
//! the same path every other exchange takes: the rules, breakpoints, the throttle, the
//! recording, the identity towards the site. Plain HTTP and TLS are taken on the same port,
//! told apart by the first byte. TLS is answered with a leaf of the proxy's CA for the
//! target's name (or the name given with `,name=NAME`), good for the listener's address as
//! well; the ALPN offered is what the target speaks (`http/1.1` alone for an `http://`
//! target). Whatever a request names — an absolute URL, its own `Host` — it goes to the
//! target, with its path and query, and with the target's `Host` (HTTP/2: `:authority`),
//! unless `,keep-host` keeps the client's. The record has `via` `reverse` on the
//! connection, the target's URL, the client's head as it came and, where the `Host` was
//! changed, the head as it left (`sent`), and a note.
//!
//! **Port forwarding** (`run --forward LISTEN=HOST:PORT`) passes TCP through to one
//! destination, unread, and records it as one `tunnel` line with its byte counts, its
//! reason `forward LISTEN`, and a connection record with `via` `forward`.
//!
//! **Neither is ever pointed at the proxy itself**: a target on an address of this machine
//! (by address, by `localhost`, or by what its name resolves to, `dns` rules included) at a
//! port of one of the proxy's own listeners is refused at start, and a connection whose
//! target has become that since (a `dns` rule set while it runs) is closed and recorded as
//! a `tunnel` line saying so: each turn of such a loop would be a new connection to it.
//!
//! **Where they listen.** On loopback unless an address that is not is given explicitly
//! (`8443=…` is `127.0.0.1:8443`); one open to the network gets the network warning. The
//! target is the operator's choice, not the client's: it is reached even when it is a
//! service on this machine and the client came over the network (anything else a rule
//! might send such a request to is judged as for every network client).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;

use crate::LocalTargets;
use crate::http1::Header;
use crate::listener::{ConnCtx, Owner, Shared};
use crate::session::ExchangeWriter;

/// Where a reverse proxy sends its requests: a scheme, a host and a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `http` or `https`.
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl Target {
    /// `host[:port]` as a URL has it: brackets around IPv6, the scheme's own port left out.
    pub fn authority(&self) -> String {
        crate::listener::authority_for(&self.scheme, &self.host, self.port)
    }

    /// `https://api.shop.example`.
    pub fn url(&self) -> String {
        format!("{}://{}", self.scheme, self.authority())
    }
}

/// `--reverse LISTEN=TARGET[,keep-host][,name=NAME]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reverse {
    pub listen: SocketAddr,
    pub target: Target,
    /// The client's `Host` (HTTP/2: `:authority`) goes to the target, not the target's.
    pub keep_host: bool,
    /// The name of the certificate shown to TLS clients: the target's host unless given.
    pub name: Option<String>,
}

impl Reverse {
    /// Reads `LISTEN=TARGET[,keep-host][,name=NAME]`: `LISTEN` is `ADDR:PORT` or a port
    /// alone (on `127.0.0.1`), `TARGET` is `http://` or `https://` with a host and an
    /// optional port and nothing after them.
    pub fn parse(spec: &str) -> Result<Reverse, String> {
        let (listen, rest) = spec.split_once('=').ok_or_else(|| format!("{spec:?}: LISTEN=TARGET, e.g. 127.0.0.1:8443=https://api.shop.example"))?;
        let listen = listen_of(listen)?;
        let mut parts = rest.split(',');
        let target = target_of(parts.next().unwrap_or_default())?;
        let (mut keep_host, mut name) = (false, None);
        for option in parts {
            match option.split_once('=') {
                None if option == "keep-host" => keep_host = true,
                Some(("name", given)) => {
                    let given = given.trim().trim_end_matches('.').to_ascii_lowercase();
                    if given.is_empty() || given.contains(['/', ' ', ':']) {
                        return Err(format!("{spec:?}: name={given} is not a name for a certificate"));
                    }
                    name = Some(given);
                }
                _ => return Err(format!("{spec:?}: {option:?} is not an option of a reverse proxy (keep-host, name=NAME)")),
            }
        }
        Ok(Reverse { listen, target, keep_host, name })
    }

    /// The name the certificate shown to TLS clients is for.
    pub fn leaf_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.target.host)
    }

    /// The URL a request with this target (origin form, or an absolute URL whose path is
    /// all that is taken) goes to.
    pub fn url_for(&self, request_target: &str) -> Result<String, String> {
        let path_and_query = if request_target.starts_with('/') {
            request_target.to_string()
        } else if request_target == "*" {
            "/".to_string()
        } else if let Some((scheme, rest)) = request_target.split_once("://")
            && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        {
            // What follows the authority; a URL without a path is for the root.
            match rest.find(['/', '?']) {
                Some(at) if rest[at..].starts_with('?') => format!("/{}", &rest[at..]),
                Some(at) => rest[at..].to_string(),
                None => "/".to_string(),
            }
        } else {
            return Err(format!("request target {request_target:?} is not a path: a reverse proxy takes requests for paths, and sends them to {}", self.target.url()));
        };
        // A fragment is not sent.
        let path_and_query = path_and_query.split('#').next().unwrap_or("/");
        Ok(format!("{}{path_and_query}", self.target.url()))
    }
}

/// `--forward LISTEN=HOST:PORT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    pub listen: SocketAddr,
    pub host: String,
    pub port: u16,
}

impl Forward {
    /// Reads `LISTEN=HOST:PORT` (`LISTEN` as for [`Reverse::parse`]).
    pub fn parse(spec: &str) -> Result<Forward, String> {
        let (listen, target) = spec.split_once('=').ok_or_else(|| format!("{spec:?}: LISTEN=HOST:PORT, e.g. 127.0.0.1:5433=db.internal:5432"))?;
        let listen = listen_of(listen)?;
        let (host, port) = crate::listener::split_host_port(target)
            .filter(|(_, port)| *port != 0)
            .filter(|(host, _)| !host.contains("//"))
            .ok_or_else(|| format!("{spec:?}: the destination is HOST:PORT, e.g. db.internal:5432 or [::1]:22"))?;
        Ok(Forward { listen, host: host.to_ascii_lowercase(), port })
    }

    /// `host:port`, brackets around IPv6.
    pub fn target(&self) -> String {
        if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }
}

/// A reverse proxy as it listens: where (the port the system chose for `:0`), and what it
/// was given.
pub(crate) struct Listening {
    pub addr: SocketAddr,
    pub spec: Reverse,
}

impl Listening {
    /// How the record of each exchange begins to say how it came.
    pub fn said(&self) -> String {
        format!("reverse proxy {} → {}", self.addr, self.spec.target.url())
    }
}

/// A port forward as it listens.
pub(crate) struct Forwarding {
    pub addr: SocketAddr,
    pub spec: Forward,
}

/// The ports of the proxy's own TCP listeners: the proxy ports, the reverse proxies, the
/// forwards, the Data API and the bridge.
pub(crate) fn own_ports(shared: &Shared) -> Vec<u16> {
    let mut ports = vec![shared.http_addr.port()];
    ports.extend(shared.socks_addr.map(|addr| addr.port()));
    ports.extend(shared.reverse.iter().map(|listening| listening.addr.port()));
    ports.extend(shared.forward.iter().map(|forwarding| forwarding.addr.port()));
    ports.extend(shared.api.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|api| api.addr().port()));
    ports.extend(shared.bridge.as_ref().map(|bridge| bridge.addr().port()));
    ports
}

/// Whether `host:port` is one of the proxy's own listeners: a port among `ports` at an
/// address of this machine, by the address, by a `localhost` name, or by what the name
/// resolves to as every path resolves it (the `dns` rules first).
pub(crate) async fn is_own_listener(resolver: &crate::spoof::Resolver, host: &str, port: u16, ports: &[u16], patience: Duration) -> bool {
    if !ports.contains(&port) {
        return false;
    }
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return crate::tls::is_local_target(ip);
    }
    if crate::tls::is_localhost_name(host) {
        return true;
    }
    match tokio::time::timeout(patience, resolver.lookup(host, port)).await {
        Ok(Ok(found)) => found.addrs.iter().any(|addr| crate::tls::is_local_target(addr.ip())),
        _ => false,
    }
}

/// Whether the target `host` is on this machine, as far as that is known without asking a
/// resolver: an address of its own, a `localhost` name, or a name a `dns` rule sends there.
fn target_is_local(shared: &Shared, host: &str) -> bool {
    let local_name = |name: &str| crate::tls::is_localhost_name(name) || name.parse::<IpAddr>().is_ok_and(crate::tls::is_local_target);
    if local_name(host) {
        return true;
    }
    match shared.upstream.resolver().spoof(host).map(|spoof| spoof.to) {
        Some(crate::spoof::Target::Addr(ip)) => crate::tls::is_local_target(ip),
        Some(crate::spoof::Target::Name(name)) => local_name(&name),
        None => false,
    }
}

/// The context of a connection to one of these listeners. The target is the operator's
/// choice, not the client's: it is reached when it is on this machine whoever the client is
/// (unless local targets are refused to everybody); anything else, as for every client. A
/// port forward reaches its destination and nothing else, so the connection may; a reverse
/// proxy's request may be sent elsewhere by a rule, so each is judged by where it goes
/// ([`ConnCtx::local_ok_at`]): its own target, or what the client may reach.
fn context(tcp: &TcpStream, peer: SocketAddr, shared: &Arc<Shared>, target_host: &str, reverse: Option<Arc<Listening>>) -> ConnCtx {
    let local_ok = match shared.local_targets {
        LocalTargets::Never => false,
        policy => crate::tls::local_targets_allowed(policy, shared.as_seen(peer).ip()) || (reverse.is_none() && target_is_local(shared, target_host)),
    };
    ConnCtx {
        shared: shared.clone(),
        client: peer.to_string(),
        owner: Arc::new(Owner::new(peer, tcp.local_addr().ok())),
        local_ok,
        chosen: None,
        notes: Arc::default(),
        conn: None,
        identity: None,
        peer: None,
        asked: None,
        transparent: false,
        throttle: Arc::default(),
        reverse,
    }
}

/// A connection whose target has become the proxy itself since it started (a `dns` rule set
/// meanwhile): closed unanswered, and one `tunnel` line says why. True when it was.
async fn refused_as_a_loop(ctx: &ConnCtx, kind: &str, listen: SocketAddr, host: &str, port: u16) -> bool {
    let shared = &ctx.shared;
    if !is_own_listener(shared.upstream.resolver(), host, port, &own_ports(shared), shared.connect_timeout).await {
        return false;
    }
    crate::tls::refused(
        ctx,
        host,
        port,
        &format!("{kind} {listen}: refused: its target is the proxy itself (one of its own listeners on this machine), and every connection would come back to it; nothing was sent"),
    );
    true
}

/// Serves one client of a reverse proxy: TLS or plain HTTP, by its first byte.
pub(crate) async fn serve_reverse(tcp: TcpStream, peer: SocketAddr, listening: Arc<Listening>, shared: Arc<Shared>) {
    let target = listening.spec.target.clone();
    let ctx = context(&tcp, peer, &shared, &target.host, Some(listening.clone()));
    if refused_as_a_loop(&ctx, "reverse", listening.addr, &target.host, target.port).await {
        return;
    }
    if crate::listener::starts_with_tls(&tcp, shared.limits.idle).await {
        crate::tls::reverse_tls(tcp, &ctx).await;
    } else {
        crate::listener::serve_http1(tcp, &target.scheme, Some(&target.authority()), &ctx).await;
    }
}

/// Serves one client of a port forward: passed through to its destination, unread.
pub(crate) async fn serve_forward(tcp: TcpStream, peer: SocketAddr, forwarding: Arc<Forwarding>, shared: Arc<Shared>) {
    let spec = &forwarding.spec;
    let ctx = context(&tcp, peer, &shared, &spec.host, None);
    if refused_as_a_loop(&ctx, "forward", forwarding.addr, &spec.host, spec.port).await {
        return;
    }
    let conn = ctx.begin_record(&spec.target(), "forward");
    let _closing = conn.closing();
    let ctx = ConnCtx { conn: Some(conn), ..ctx };
    crate::tls::forward(tcp, &spec.host, spec.port, &format!("forward {}", forwarding.addr), &ctx).await;
}

/// Points a request that came to a reverse proxy at its target. `url` is the target's URL
/// for it ([`Reverse::url_for`]); `headers` are the client's and become what leaves: the
/// target's `Host` (HTTP/2: `:authority`, `:scheme`, `:path`) where the client's stood,
/// unless `keep-host`. The record gets a note, and `sent` when the head changed.
pub(crate) fn retarget(listening: &Listening, record: &mut ExchangeWriter, method: &str, url: &str, headers: &mut Vec<Header>) {
    let mut out = crate::rules::Outgoing::new(method, url, headers.clone());
    let kept = crate::rules::map::retarget(&mut out, url, listening.spec.keep_host);
    let changed = out.headers != *headers;
    record.note(&match (listening.spec.keep_host, changed) {
        (true, _) => format!("{}: the request went to the target with the client's Host (keep-host)", listening.said()),
        (false, true) => format!("{}: the request went to the target, with its Host {} in place of the client's", listening.said(), listening.spec.target.authority()),
        (false, false) => format!("{}: the request went to the target", listening.said()),
    });
    if let Some(kept) = kept {
        record.note(&kept);
    }
    if changed {
        record.sent(method, url, out.headers.clone());
        *headers = out.headers;
    }
}

/// `TARGET`: `http://` or `https://`, a host, a port when it is not the scheme's own, and
/// nothing after them but a `/`.
fn target_of(text: &str) -> Result<Target, String> {
    let (scheme, rest) = text.split_once("://").ok_or_else(|| format!("{text:?}: a target is http:// or https:// and a host, e.g. https://api.shop.example"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("{text:?}: a target is http:// or https:// and a host"));
    }
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#']) {
        return Err(format!("{text:?}: a target has a host and a port and not a path or a query: every request keeps its own path"));
    }
    if authority.contains('@') {
        return Err(format!("{text:?}: a target has no user name or password"));
    }
    if authority.is_empty() {
        return Err(format!("{text:?}: no host"));
    }
    let default = if scheme == "https" { 443 } else { 80 };
    let (host, port) = match crate::listener::split_host_port(authority) {
        Some((host, port)) if port != 0 => (host, port),
        Some(_) => return Err(format!("{text:?}: port 0 is no port to send to")),
        // A colon that is not followed by a port, or by too large a one.
        None if authority.rsplit_once(':').is_some_and(|(host, port)| !port.is_empty() && !host.ends_with(':') && (!host.starts_with('[') || host.ends_with(']'))) => {
            return Err(format!("{text:?}: the port is not a port (1 to 65535)"));
        }
        None => (authority.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(authority).to_string(), default),
    };
    if host.is_empty() {
        return Err(format!("{text:?}: no host"));
    }
    Ok(Target { scheme, host: host.to_ascii_lowercase(), port })
}

/// `LISTEN`: an address and port, or a port alone on loopback.
fn listen_of(text: &str) -> Result<SocketAddr, String> {
    if let Ok(port) = text.parse::<u16>() {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    text.parse::<SocketAddr>().map_err(|_| format!("{text:?} is not an address to listen on: ADDR:PORT, or a port alone for 127.0.0.1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_reverse_and_forward_specs_are_read_as_documented() {
        let reverse = Reverse::parse("127.0.0.1:8443=https://api.shop.example").unwrap();
        assert_eq!(reverse, Reverse { listen: addr("127.0.0.1:8443"), target: Target { scheme: "https".into(), host: "api.shop.example".into(), port: 443 }, keep_host: false, name: None });
        assert_eq!((reverse.target.authority(), reverse.target.url(), reverse.leaf_name()), ("api.shop.example".to_string(), "https://api.shop.example".to_string(), "api.shop.example"));
        // A port alone is on loopback; the target's port, a trailing slash, the options.
        let reverse = Reverse::parse("8080=http://Localhost:3000/,keep-host,name=dev.test").unwrap();
        assert_eq!(reverse.listen, addr("127.0.0.1:8080"));
        assert_eq!(reverse.target, Target { scheme: "http".into(), host: "localhost".into(), port: 3000 });
        assert!(reverse.keep_host);
        assert_eq!(reverse.leaf_name(), "dev.test");
        assert_eq!(reverse.target.authority(), "localhost:3000");
        let v6 = Reverse::parse("[::1]:8443=https://[::1]:9443").unwrap();
        assert_eq!((v6.listen, v6.target.host.as_str(), v6.target.authority()), (addr("[::1]:8443"), "::1", "[::1]:9443".to_string()));
        assert_eq!(Reverse::parse("0.0.0.0:8443=http://10.0.0.5").unwrap().listen, addr("0.0.0.0:8443"));

        for (bad, why) in [
            ("https://api.shop.example", "LISTEN=TARGET"),
            ("8443=api.shop.example", "http:// or https://"),
            ("8443=ftp://api.shop.example", "http:// or https://"),
            ("8443=https://", "no host"),
            ("8443=https://api.shop.example/v2", "a path"),
            ("8443=https://api.shop.example?x=1", "a path"),
            ("8443=https://user:pw@api.shop.example", "user"),
            ("8443=https://api.shop.example:0", "port"),
            ("8443=https://api.shop.example:99999", "port"),
            ("host:8443=https://api.shop.example", "not an address"),
            ("8443=https://api.shop.example,sideways", "sideways"),
            ("8443=https://api.shop.example,name=", "name"),
        ] {
            let said = Reverse::parse(bad).expect_err(bad);
            assert!(said.contains(why), "{bad}: {said}");
        }

        let forward = Forward::parse("5433=db.internal:5432").unwrap();
        assert_eq!(forward, Forward { listen: addr("127.0.0.1:5433"), host: "db.internal".into(), port: 5432 });
        assert_eq!(forward.target(), "db.internal:5432");
        assert_eq!(Forward::parse("127.0.0.2:2222=[::1]:22").unwrap().target(), "[::1]:22");
        for (bad, why) in [("5433", "LISTEN=HOST:PORT"), ("5433=db.internal", "HOST:PORT"), ("5433=:22", "HOST:PORT"), ("5433=db.internal:x", "HOST:PORT"), ("5433=http://db:1", "HOST:PORT")] {
            let said = Forward::parse(bad).expect_err(bad);
            assert!(said.contains(why), "{bad}: {said}");
        }
    }

    #[test]
    fn every_request_goes_to_the_target_with_its_path_and_query() {
        let reverse = Reverse::parse("8443=https://api.shop.example:8443").unwrap();
        assert_eq!(reverse.url_for("/v1/items?x=1").unwrap(), "https://api.shop.example:8443/v1/items?x=1");
        // Whatever an absolute URL names, its path and query are all that is taken.
        assert_eq!(reverse.url_for("http://elsewhere.example/v1/items?x=1").unwrap(), "https://api.shop.example:8443/v1/items?x=1");
        assert_eq!(reverse.url_for("https://elsewhere.example").unwrap(), "https://api.shop.example:8443/");
        assert_eq!(reverse.url_for("http://elsewhere.example?q").unwrap(), "https://api.shop.example:8443/?q");
        // `OPTIONS *` is for the server: the target's root.
        assert_eq!(reverse.url_for("*").unwrap(), "https://api.shop.example:8443/");
        // A CONNECT's target is no request target here.
        assert!(reverse.url_for("elsewhere.example:443").unwrap_err().contains("not a path"));
    }
}
