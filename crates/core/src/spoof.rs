//! DNS spoofing: the `dns` rules ([`crate::rules::file::Dns`]) say that a name resolves to
//! another address, or to another name's addresses, than the system's resolver says.
//!
//! **One decision, one resolution.** [`Resolver::spoof`] is the one place that decides
//! whether a name is spoofed and to what; [`Resolver::lookup`] the one place that turns a
//! name into addresses with it. Every path of the proxy that resolves a name goes through
//! them: the upstream client's resolver for HTTP/1, HTTP/2 and HTTP/3 over TCP (and Repeat,
//! Compose, the launched browser's requests), the HTTP/3 client over QUIC, the proxy's own
//! connections (tunnels by name, SOCKS by name, upgrades and WebSockets, the ALPN probe),
//! the check whether a name is the proxy itself, and the WireGuard DNS that answers
//! devices ([`crate::wg::dns`]).
//!
//! **And nothing else.** An address is never spoofed: what a client connected to by address
//! (SOCKS by address, a device that asked the proxy's DNS) goes where the client chose. A
//! name a rule sends to another name is resolved once more by the system, not by the rules:
//! no chain of rules, no loop. Through an upstream proxy names are resolved there, and the
//! rules are not applied (the record says so).
//!
//! A spoofed address is an address like any other to the local-target rule: a client from
//! the network is not taken to this machine's own services by a spoof either.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Where a spoofed name leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Addr(IpAddr),
    /// Another name, resolved by the system in its place.
    Name(String),
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Addr(ip) => write!(f, "{ip}"),
            Target::Name(name) => f.write_str(name),
        }
    }
}

/// A `dns` rule that is switched on, made ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spoof {
    /// `dns#N`.
    pub id: String,
    /// Lower case, without a last dot; `*` and `?` as in a match's host.
    pub host: String,
    pub to: Target,
}

impl Spoof {
    /// `*.shop.example → 127.0.0.1`.
    pub fn said(&self) -> String {
        format!("{} → {}", self.host, self.to)
    }

    /// What a record says of a name that was resolved by this rule.
    pub fn note(&self, name: &str) -> String {
        format!("{}: {name} was resolved by the DNS rule {}, not by the system's resolver", self.id, self.said())
    }
}

/// A name as it is compared: lower case, without brackets or a last dot.
fn normal(host: &str) -> String {
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// Whether `host` is an address (a name is never one).
fn is_address(host: &str) -> bool {
    normal(host).parse::<IpAddr>().is_ok()
}

/// The `host` of a `dns` rule, checked: a name with wildcards, nothing more.
pub(crate) fn check_host(host: &str) -> Result<String, String> {
    let name = normal(host.trim());
    if name.is_empty() {
        return Err("host is empty: say the name it spoofs, e.g. \"*.shop.example\"".to_string());
    }
    if is_address(&name) {
        return Err(format!("host {host:?} is an address: nothing resolves an address, so there is nothing to spoof"));
    }
    if name.contains(':') && !name.contains('/') {
        return Err(format!("host {host:?} has a port in it: a name resolves to an address for every port"));
    }
    if name.len() > 253 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'*' | b'?')) {
        return Err(format!("host {host:?} is not a name: letters, digits, - _ and dots, with * and ? as wildcards"));
    }
    Ok(name)
}

/// The `to` of a `dns` rule, checked: an address (IPv6 with or without brackets), or a name
/// without wildcards.
pub(crate) fn check_to(to: &str) -> Result<Target, String> {
    let trimmed = to.trim();
    if trimmed.is_empty() {
        return Err("to is empty: say an address (127.0.0.1) or a name (other.host.example)".to_string());
    }
    let name = normal(trimmed);
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Ok(Target::Addr(ip));
    }
    if name.contains(['*', '?']) {
        return Err(format!("to {to:?} has a wildcard: it is one address or one name"));
    }
    if name.contains(':') && !name.contains('/') {
        return Err(format!("to {to:?} has a port in it: a spoof changes the address, the port is the request's"));
    }
    if name.len() > 253 || name.split('.').any(str::is_empty) || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')) {
        return Err(format!("to {to:?} is neither an address nor a name: letters, digits, - _ and dots"));
    }
    Ok(Target::Name(name))
}

/// What a name resolved to, and the rule that decided it when one did.
#[derive(Debug, Clone)]
pub struct Looked {
    pub addrs: Vec<SocketAddr>,
    pub spoof: Option<Spoof>,
}

/// The `dns` rules in force, for every path that resolves a name. One per proxy, held by the
/// upstream side and handed to everything else; it is set with the rules.
#[derive(Debug, Default)]
pub struct Resolver {
    spoofs: RwLock<Arc<Vec<Spoof>>>,
    /// Counts the changes of the rules: what keeps connections made by a name (the upstream
    /// client's) keeps them by this too, so that a changed rule is not answered by a
    /// connection made under the old one.
    generation: AtomicU64,
}

impl Resolver {
    /// The rules from now on: those that are switched on, in the order of the file.
    pub fn set(&self, spoofs: Vec<Spoof>) {
        let mut held = self.spoofs.write().unwrap_or_else(|e| e.into_inner());
        if **held != spoofs {
            *held = Arc::new(spoofs);
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// The rules in force.
    pub fn spoofs(&self) -> Arc<Vec<Spoof>> {
        self.spoofs.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The rule that spoofs `host`: the first that matches. Never one for an address.
    pub fn spoof(&self, host: &str) -> Option<Spoof> {
        let name = normal(host);
        if name.is_empty() || is_address(&name) {
            return None;
        }
        self.spoofs().iter().find(|spoof| crate::rules::matcher::glob(&spoof.host, &name)).cloned()
    }

    /// The addresses of `host` at `port`: itself when it is an address, the spoof's when a
    /// rule spoofs it (a name it leads to is asked of the system), else the system's.
    pub async fn lookup(&self, host: &str, port: u16) -> io::Result<Looked> {
        let name = normal(host);
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Ok(Looked { addrs: vec![SocketAddr::new(ip, port)], spoof: None });
        }
        let spoof = self.spoof(&name);
        let addrs = match spoof.as_ref().map(|spoof| &spoof.to) {
            Some(Target::Addr(ip)) => vec![SocketAddr::new(*ip, port)],
            Some(Target::Name(other)) => tokio::net::lookup_host((other.as_str(), port)).await.map_err(|e| io::Error::new(e.kind(), format!("{other}, where a DNS rule sends {host}: {e}")))?.collect(),
            None => tokio::net::lookup_host((host, port)).await?.collect(),
        };
        Ok(Looked { addrs, spoof })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spoof(id: usize, host: &str, to: &str) -> Spoof {
        Spoof { id: format!("dns#{id}"), host: check_host(host).unwrap(), to: check_to(to).unwrap() }
    }

    #[tokio::test]
    async fn wildcards_and_exact_names() {
        let resolver = Resolver::default();
        resolver.set(vec![spoof(0, "api.shop.example", "10.0.0.5"), spoof(1, "*.shop.example", "127.0.0.1"), spoof(3, "w?b.example", "::1"), spoof(4, "Exact.Example.", "localhost")]);
        let by = |host: &str| resolver.spoof(host).map(|spoof| spoof.id);
        // An exact name is itself, whatever its case, with or without its last dot.
        assert_eq!(by("API.shop.example"), Some("dns#0".into()), "the first rule that matches decides");
        assert_eq!(by("exact.example"), Some("dns#4".into()));
        assert_eq!(by("EXACT.EXAMPLE."), Some("dns#4".into()));
        assert_eq!(by("www.exact.example"), None);
        // `*.name`: the names below it, at any depth, and not the name itself.
        assert_eq!(by("www.shop.example"), Some("dns#1".into()));
        assert_eq!(by("a.b.shop.example"), Some("dns#1".into()));
        assert_eq!(by("shop.example"), None);
        assert_eq!(by("badshop.example"), None);
        assert_eq!(by("www.shop.example.evil.test"), None);
        // `?` is one character.
        assert_eq!((by("web.example"), by("wb.example"), by("weeb.example")), (Some("dns#3".into()), None, None));
        // An address is never spoofed.
        assert_eq!((by("127.0.0.1"), by("[::1]"), by("::1")), (None, None, None));

        // Resolved: an address to itself, a spoofed name to the rule's address at the port
        // asked for, a name that leads to a name to that name's addresses.
        let looked = resolver.lookup("www.shop.example", 8443).await.unwrap();
        assert_eq!((looked.addrs, looked.spoof.map(|s| s.id)), (vec!["127.0.0.1:8443".parse().unwrap()], Some("dns#1".to_string())));
        let looked = resolver.lookup("web.example", 80).await.unwrap();
        assert_eq!(looked.addrs, vec!["[::1]:80".parse().unwrap()]);
        let looked = resolver.lookup("exact.example", 443).await.unwrap();
        assert!(!looked.addrs.is_empty() && looked.addrs.iter().all(|addr| addr.ip().is_loopback() && addr.port() == 443), "{:?}", looked.addrs);
        let looked = resolver.lookup("10.1.2.3", 9).await.unwrap();
        assert_eq!((looked.addrs, looked.spoof), (vec!["10.1.2.3:9".parse().unwrap()], None));
        // A name no rule is for is the system's: one that does not exist does not resolve.
        assert!(resolver.lookup("nothing.invalid", 80).await.is_err());

        // A change of the rules is counted; setting the same rules again is none.
        let before = resolver.generation();
        resolver.set(resolver.spoofs().to_vec());
        assert_eq!(resolver.generation(), before);
        resolver.set(Vec::new());
        assert_eq!((resolver.generation(), by("www.shop.example")), (before + 1, None));
        assert_eq!(spoof(1, "*.shop.example", "127.0.0.1").note("www.shop.example"), "dns#1: www.shop.example was resolved by the DNS rule *.shop.example → 127.0.0.1, not by the system's resolver");
    }
}
