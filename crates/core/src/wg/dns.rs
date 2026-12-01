//! DNS for the devices in the tunnel, and the names they asked for.
//!
//! A peer's profile names the server's address as its resolver. What arrives there on
//! port 53 — UDP, and TCP for what did not fit a datagram — is answered here, by the
//! proxy itself, and never forwarded as a packet:
//!
//! - **A** is asked of the system's resolver (the one every program on this machine
//!   uses, [`SystemResolver`]) and answered with a time to live of [`TTL`] seconds: the
//!   system's resolver gives none.
//! - **AAAA** is answered with nothing (`NOERROR`, no record): IPv6 is not routed in the
//!   tunnel, and a device that is told a site has no IPv6 address stays on IPv4.
//! - Every other type, class and operation is answered `NOTIMP`.
//! - `geist.proxy` is the server's own address ([`super::SERVER_ADDR`]), where port 80
//!   serves the certificate page. Nobody else is asked for that name.
//! - A name a `dns` rule spoofs ([`crate::spoof`]) is answered as the rule says: with its
//!   address (an IPv6 one is no A record), or with the addresses the resolver gives for the
//!   name it leads to. The resolver is not asked for the spoofed name. The answer is what
//!   the system's would be for a name of that address: a device that is told a loopback
//!   address goes to its own, and one told this machine's address is held to the
//!   local-target rule when it connects there.
//! - What is not a query this parser can read is dropped without an answer.
//!
//! **Bounds.** A peer is answered at most [`QUERIES_PER_SECOND`] times a second (what is
//! beyond that is dropped), and at most [`MAX_LOOKUPS`] questions are with the system's
//! resolver at one time (one more is answered `SERVFAIL` at once): a device cannot make
//! this machine hammer its resolver, or take every thread there is.
//!
//! **Names.** Every address an answer gave is remembered with the name that was asked
//! for ([`Names`]), per peer, the last [`MAX_NAMES`] of them. A connection the device then
//! opens to such an address is labelled with the name, and when its TLS hello names no
//! server, the name is what the connection is intercepted as.
//!
//! The parser is written here: one question out of a query and one answer back is all
//! that is needed, and it is small enough to be tested against every kind of rubbish
//! (see the tests). It follows no compression pointer — a question has no use for one —
//! so there is nothing in it that could loop.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::SERVER_ADDR;
use super::endpoint::PeerId;

/// The time to live of every answer, in seconds.
pub const TTL: u32 = 30;
/// How many addresses are remembered with their names for one peer; the oldest go first.
pub const MAX_NAMES: usize = 10_000;
/// How many queries of one peer are looked at in a second (and as many at once, after a
/// pause).
pub const QUERIES_PER_SECOND: u32 = 200;
/// How many questions may be with the system's resolver at one time.
pub const MAX_LOOKUPS: usize = 64;
/// How many addresses one answer carries at most.
pub const MAX_ADDRESSES: usize = 32;
/// How long the system's resolver is waited for; then the answer is `SERVFAIL`.
const LOOKUP_PATIENCE: Duration = Duration::from_secs(5);
/// The longest answer over UDP to a device that did not say it takes more (RFC 1035).
const UDP_LIMIT: usize = 512;
/// The longest answer over UDP to a device that said it takes more (EDNS): what fits one
/// packet of the tunnel without fragments.
const EDNS_LIMIT: usize = 1232;
/// The longest query taken over TCP. (A question is at most 271 bytes; the rest is room
/// for the options a device may add.)
const MAX_TCP_QUERY: usize = 4096;
/// How many queries one TCP connection may carry, and how long it may be silent.
const MAX_TCP_QUERIES: usize = 64;
const TCP_IDLE: Duration = Duration::from_secs(10);

const HEADER: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;

const NOERROR: u8 = 0;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const NOTIMP: u8 = 4;

/// One question, as a device asked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Query {
    id: u16,
    opcode: u8,
    /// Recursion desired: said back as it was asked.
    rd: bool,
    /// The name in lower case, its labels joined by dots, without the last dot.
    pub name: String,
    /// The name is one a resolver can be asked for: letters, digits, `-` and `_` in every
    /// label, and at least one label.
    askable: bool,
    pub qtype: u16,
    qclass: u16,
    /// The question exactly as it was sent (the name in the device's spelling: some mix
    /// the case on purpose and want it back), to be said back.
    question: Vec<u8>,
    /// The largest answer over UDP the device said it takes (EDNS), when it said so.
    edns: Option<u16>,
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

/// Reads a query: a header that says "query" and "one question", and that question.
/// `None` for everything else — an answer, no question or several, a name that is not
/// written out label by label, anything cut short. Whatever follows the question is not
/// read, but for one thing: an EDNS record right after it, for the size the device takes.
///
/// The work is bounded by the name's length, 255 bytes at most.
pub(crate) fn parse(packet: &[u8]) -> Option<Query> {
    let (id, flags, questions) = (u16_at(packet, 0)?, u16_at(packet, 2)?, u16_at(packet, 4)?);
    let (answers, authorities, additionals) = (u16_at(packet, 6)?, u16_at(packet, 8)?, u16_at(packet, 10)?);
    if flags & 0x8000 != 0 || questions != 1 {
        return None;
    }
    let mut at = HEADER;
    let mut name = String::new();
    let mut askable = true;
    loop {
        let len = usize::from(*packet.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        // A pointer (the two high bits) or a kind of label that was never used: a
        // question is written out.
        if len > 63 {
            return None;
        }
        let label = packet.get(at..at + len)?;
        at += len;
        // The whole name, lengths included, is at most 255 bytes.
        if at - HEADER + 1 > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for byte in label {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                name.push(char::from(byte.to_ascii_lowercase()));
            } else {
                askable = false;
                name.push('?');
            }
        }
    }
    let (qtype, qclass) = (u16_at(packet, at)?, u16_at(packet, at + 2)?);
    at += 4;
    let question = packet[HEADER..at].to_vec();
    // EDNS: a record of the root's, of type OPT, whose class is the size.
    let edns = (answers == 0 && authorities == 0 && additionals >= 1 && packet.get(at) == Some(&0) && u16_at(packet, at + 1) == Some(TYPE_OPT))
        .then(|| u16_at(packet, at + 3))
        .flatten()
        .filter(|_| u16_at(packet, at + 9).is_some_and(|len| packet.len() >= at + 11 + usize::from(len)));
    Some(Query { id, opcode: ((flags >> 11) & 0xf) as u8, rd: flags & 0x0100 != 0, askable: askable && !name.is_empty(), name, qtype, qclass, question, edns })
}

impl Query {
    /// The longest answer this query may be given over UDP.
    fn udp_limit(&self) -> usize {
        self.edns.map_or(UDP_LIMIT, |size| usize::from(size).clamp(UDP_LIMIT, EDNS_LIMIT))
    }

    /// The answer: the question said back, `rcode`, and one A record for each of
    /// `addresses`. One that would be longer than `limit` bytes goes without its records
    /// and says that it was cut short (TC): the device asks again over TCP.
    pub(crate) fn response(&self, rcode: u8, addresses: &[Ipv4Addr], limit: usize) -> Vec<u8> {
        let build = |addresses: &[Ipv4Addr], truncated: bool| {
            // An answer, with recursion available; the operation and "recursion desired"
            // as they were asked.
            let (cut, desired) = (if truncated { 0x0200 } else { 0 }, if self.rd { 0x0100 } else { 0 });
            let flags = 0x8000 | (u16::from(self.opcode) << 11) | cut | desired | 0x0080 | u16::from(rcode);
            let mut out = Vec::with_capacity(HEADER + self.question.len() + 16 * addresses.len() + 11);
            out.extend_from_slice(&self.id.to_be_bytes());
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&(addresses.len() as u16).to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&u16::from(self.edns.is_some()).to_be_bytes());
            out.extend_from_slice(&self.question);
            for address in addresses {
                // The name: the one of the question, by a pointer to it.
                out.extend_from_slice(&[0xc0, HEADER as u8]);
                out.extend_from_slice(&TYPE_A.to_be_bytes());
                out.extend_from_slice(&CLASS_IN.to_be_bytes());
                out.extend_from_slice(&TTL.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&address.octets());
            }
            if self.edns.is_some() {
                // EDNS back: the root, OPT, the size taken here, nothing else.
                out.push(0);
                out.extend_from_slice(&TYPE_OPT.to_be_bytes());
                out.extend_from_slice(&(EDNS_LIMIT as u16).to_be_bytes());
                out.extend_from_slice(&[0; 6]);
            }
            out
        };
        let addresses = &addresses[..addresses.len().min(MAX_ADDRESSES)];
        let whole = build(addresses, false);
        if whole.len() <= limit { whole } else { build(&[], true) }
    }
}

/// What the system's resolver said of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// Its IPv4 addresses; none when it has only others.
    Found(Vec<Ipv4Addr>),
    /// There is no such name.
    NoSuchName,
    /// The resolver could not say.
    Failed,
}

/// Who is asked for a name's addresses. It may take its time: it is called on a thread
/// that may block.
pub trait Resolver: Send + Sync + 'static {
    fn lookup(&self, name: &str) -> Lookup;
}

impl<F: Fn(&str) -> Lookup + Send + Sync + 'static> Resolver for F {
    fn lookup(&self, name: &str) -> Lookup {
        self(name)
    }
}

/// The resolver every program on this machine uses (`getaddrinfo`): its configured
/// servers, its hosts file, its cache.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn lookup(&self, name: &str) -> Lookup {
        match (name, 0u16).to_socket_addrs() {
            Ok(found) => {
                let mut addresses = Vec::new();
                for address in found {
                    if let IpAddr::V4(v4) = address.ip()
                        && !addresses.contains(&v4)
                    {
                        addresses.push(v4);
                    }
                }
                Lookup::Found(addresses)
            }
            // The system says which of the two it is only in words ("nodename nor servname
            // provided, or not known" here, "Name or service not known" elsewhere).
            Err(e) if e.to_string().contains("not known") => Lookup::NoSuchName,
            Err(_) => Lookup::Failed,
        }
    }
}

#[derive(Default)]
struct PeerNames {
    /// The name last asked for that was answered with this address, and when (a count).
    by_address: HashMap<Ipv4Addr, (Arc<str>, u64)>,
    /// The order they came in; an entry whose count is not the address's any more is stale.
    order: VecDeque<(Ipv4Addr, u64)>,
    count: u64,
}

/// Per peer: address → the name the device last asked for and was answered that address
/// for. At most [`MAX_NAMES`] addresses a peer; the one remembered longest ago goes first.
#[derive(Default)]
pub struct Names {
    peers: Mutex<HashMap<PeerId, PeerNames>>,
}

impl Names {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PeerId, PeerNames>> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `peer` was told that `name` is at `address`.
    pub fn remember(&self, peer: PeerId, address: Ipv4Addr, name: &Arc<str>) {
        let mut peers = self.lock();
        let names = peers.entry(peer).or_default();
        names.count += 1;
        let count = names.count;
        names.by_address.insert(address, (name.clone(), count));
        names.order.push_back((address, count));
        while names.by_address.len() > MAX_NAMES {
            let Some((oldest, at)) = names.order.pop_front() else { break };
            if names.by_address.get(&oldest).is_some_and(|(_, now)| *now == at) {
                names.by_address.remove(&oldest);
            }
        }
        // The same addresses asked for again and again leave stale entries in the order:
        // they are swept out before they are more than the live ones.
        if names.order.len() > 2 * MAX_NAMES {
            let live = &names.by_address;
            names.order.retain(|(address, at)| live.get(address).is_some_and(|(_, now)| now == at));
        }
    }

    /// The name `peer` last asked for that was answered with `address`.
    pub fn get(&self, peer: PeerId, address: Ipv4Addr) -> Option<Arc<str>> {
        self.lock().get(&peer)?.by_address.get(&address).map(|(name, _)| name.clone())
    }

    /// How many addresses are remembered for `peer`.
    pub fn len(&self, peer: PeerId) -> usize {
        self.lock().get(&peer).map_or(0, |names| names.by_address.len())
    }

    /// Forgets everything of the peers `gone` says are peers no more.
    pub(crate) fn forget(&self, gone: impl Fn(&PeerId) -> bool) {
        self.lock().retain(|peer, _| !gone(peer));
    }
}

/// How many queries a peer may still have looked at: [`QUERIES_PER_SECOND`] a second.
struct Bucket {
    left: f64,
    at: Instant,
}

impl Bucket {
    fn take(&mut self, now: Instant) -> bool {
        let rate = f64::from(QUERIES_PER_SECOND);
        self.left = (self.left + now.saturating_duration_since(self.at).as_secs_f64() * rate).min(rate);
        self.at = now;
        if self.left < 1.0 {
            return false;
        }
        self.left -= 1.0;
        true
    }
}

/// The DNS service of one stack.
pub(crate) struct Dns {
    resolver: Mutex<Arc<dyn Resolver>>,
    /// The proxy's `dns` rules, asked before the resolver.
    spoofs: Arc<crate::spoof::Resolver>,
    pub names: Names,
    buckets: Mutex<HashMap<PeerId, Bucket>>,
    lookups: Arc<Semaphore>,
    /// Queries that were answered, and what was dropped without an answer: not a query,
    /// or more than the peer may ask.
    pub answered: AtomicU64,
    pub dropped: AtomicU64,
}

/// What becomes of a query.
pub(crate) enum Step {
    /// No answer.
    Drop,
    /// This answer, now.
    Reply(Vec<u8>),
    /// The resolver is asked first.
    Lookup(Pending),
}

/// A question that is on its way to the resolver.
pub(crate) struct Pending {
    dns: Arc<Dns>,
    peer: PeerId,
    query: Query,
    /// The name the resolver is asked for: the query's, or the one a `dns` rule leads it to.
    lookup: String,
    limit: usize,
    place: OwnedSemaphorePermit,
}

impl Dns {
    /// Without `dns` rules.
    #[cfg(test)]
    pub fn new() -> Arc<Dns> {
        Dns::with_spoofs(Arc::default())
    }

    /// With the proxy's `dns` rules, asked before the resolver.
    pub fn with_spoofs(spoofs: Arc<crate::spoof::Resolver>) -> Arc<Dns> {
        Arc::new(Dns {
            resolver: Mutex::new(Arc::new(SystemResolver)),
            spoofs,
            names: Names::default(),
            buckets: Mutex::new(HashMap::new()),
            lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
            answered: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        })
    }

    /// Another resolver than the system's, for the questions from here on.
    pub fn set_resolver(&self, resolver: Arc<dyn Resolver>) {
        *self.resolver.lock().unwrap_or_else(|e| e.into_inner()) = resolver;
    }

    /// Forgets the peers `gone` says are peers no more.
    pub fn forget(&self, gone: impl Fn(&PeerId) -> bool) {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).retain(|peer, _| !gone(peer));
        self.names.forget(gone);
    }

    fn allowed(&self, peer: PeerId, now: Instant) -> bool {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        buckets.entry(peer).or_insert(Bucket { left: f64::from(QUERIES_PER_SECOND), at: now }).take(now)
    }

    /// Takes one message of `peer`'s in: `tcp` when it came over TCP, where an answer may
    /// be as long as it is. Nothing here waits.
    pub fn take(self: &Arc<Self>, peer: PeerId, message: &[u8], tcp: bool) -> Step {
        let query = parse(message).filter(|_| self.allowed(peer, Instant::now()));
        let Some(query) = query else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Step::Drop;
        };
        self.answered.fetch_add(1, Ordering::Relaxed);
        let limit = if tcp { usize::from(u16::MAX) } else { query.udp_limit() };
        let reply = |rcode: u8, addresses: &[Ipv4Addr]| Step::Reply(query.response(rcode, addresses, limit));
        if query.opcode != 0 || query.qclass != CLASS_IN {
            return reply(NOTIMP, &[]);
        }
        // A name a `dns` rule spoofs is answered as the rule says.
        // (The proxy's own name is its own, whatever a rule says.)
        let ours = query.name.eq_ignore_ascii_case(crate::caserve::MAGIC_HOST);
        let spoof = (query.qtype == TYPE_A && query.askable && !ours).then(|| self.spoofs.spoof(&query.name)).flatten();
        let lookup = match spoof.map(|spoof| spoof.to) {
            Some(crate::spoof::Target::Addr(std::net::IpAddr::V4(address))) => {
                let name: Arc<str> = Arc::from(query.name.as_str());
                self.names.remember(peer, address, &name);
                return reply(NOERROR, &[address]);
            }
            // IPv6 is not routed in the tunnel: a name of an IPv6 address has no A record.
            Some(crate::spoof::Target::Addr(std::net::IpAddr::V6(_))) => return reply(NOERROR, &[]),
            Some(crate::spoof::Target::Name(other)) => other,
            None => query.name.clone(),
        };
        match query.qtype {
            TYPE_A if query.name.eq_ignore_ascii_case(crate::caserve::MAGIC_HOST) => reply(NOERROR, &[SERVER_ADDR]),
            TYPE_A if !query.askable => reply(NXDOMAIN, &[]),
            TYPE_A => match self.lookups.clone().try_acquire_owned() {
                Ok(place) => Step::Lookup(Pending { dns: self.clone(), peer, query, lookup, limit, place }),
                Err(_) => reply(SERVFAIL, &[]),
            },
            TYPE_AAAA => reply(NOERROR, &[]),
            _ => reply(NOTIMP, &[]),
        }
    }
}

impl Pending {
    /// Asks the resolver and makes the answer; the addresses it gives are remembered with
    /// the name. The resolver has [`LOOKUP_PATIENCE`]; its place among the lookups is
    /// held until it has really come back, however long that is.
    pub async fn answer(self) -> Vec<u8> {
        let Pending { dns, peer, query, lookup, limit, place } = self;
        let resolver = dns.resolver.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let name = lookup;
        let asking = tokio::task::spawn_blocking(move || {
            let _place = place;
            resolver.lookup(&name)
        });
        match tokio::time::timeout(LOOKUP_PATIENCE, asking).await {
            Ok(Ok(Lookup::Found(mut addresses))) => {
                addresses.truncate(MAX_ADDRESSES);
                let name: Arc<str> = Arc::from(query.name.as_str());
                for address in &addresses {
                    dns.names.remember(peer, *address, &name);
                }
                query.response(NOERROR, &addresses, limit)
            }
            Ok(Ok(Lookup::NoSuchName)) => query.response(NXDOMAIN, &[], limit),
            _ => query.response(SERVFAIL, &[], limit),
        }
    }
}

/// DNS over TCP on one connection of `peer`'s: each message has its length in front, two
/// bytes. Ends when the device closes, is silent for too long, has asked as often as one
/// connection may, or sends what is not a query.
pub(crate) async fn serve_tcp<IO: AsyncRead + AsyncWrite + Unpin>(mut io: IO, peer: PeerId, dns: Arc<Dns>) {
    for _ in 0..MAX_TCP_QUERIES {
        let read = async {
            let len = usize::from(io.read_u16().await.ok()?);
            if !(HEADER..=MAX_TCP_QUERY).contains(&len) {
                return None;
            }
            let mut message = vec![0u8; len];
            io.read_exact(&mut message).await.ok()?;
            Some(message)
        };
        let Ok(Some(message)) = tokio::time::timeout(TCP_IDLE, read).await else { break };
        let answer = match dns.take(peer, &message, true) {
            Step::Drop => break,
            Step::Reply(answer) => answer,
            Step::Lookup(pending) => pending.answer().await,
        };
        let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&answer);
        let written = async {
            io.write_all(&framed).await?;
            io.flush().await
        };
        if !matches!(tokio::time::timeout(TCP_IDLE, written).await, Ok(Ok(()))) {
            break;
        }
    }
    let _ = io.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `name` (labels as given, in the spelling given).
    pub(crate) fn query(id: u16, name: &str, qtype: u16, edns: Option<u16>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(edns.is_some())]);
        for label in name.split('.').filter(|label| !label.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        if let Some(size) = edns {
            out.push(0);
            out.extend_from_slice(&TYPE_OPT.to_be_bytes());
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(&[0; 6]);
        }
        out
    }

    fn peer(n: u8) -> PeerId {
        PeerId::from_public_key([n; 32])
    }

    /// The same numbers on every run.
    struct Dice(u64);

    impl Dice {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn a_query_is_read_and_said_back_in_the_answer() {
        let asked = query(0xbeef, "ExAmple.Test", TYPE_A, None);
        let q = parse(&asked).unwrap();
        assert_eq!((q.id, q.name.as_str(), q.qtype, q.qclass, q.rd, q.opcode, q.askable, q.edns), (0xbeef, "example.test", TYPE_A, CLASS_IN, true, 0, true, None));
        // The question goes back as it came, the device's spelling of the name included.
        assert_eq!(q.question, asked[HEADER..]);

        let answer = q.response(NOERROR, &[Ipv4Addr::new(192, 0, 2, 7), Ipv4Addr::new(192, 0, 2, 8)], 512);
        // id; an answer, recursion desired and available, no error; one question, two answers.
        assert_eq!(answer[..HEADER], [0xbe, 0xef, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
        assert_eq!(answer[HEADER..HEADER + q.question.len()], q.question[..]);
        let records = &answer[HEADER + q.question.len()..];
        assert_eq!(records.len(), 32);
        // The question's name by pointer, A, IN, thirty seconds, four bytes, the address.
        assert_eq!(records[..16], [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 7]);
        assert_eq!(records[28..], [192, 0, 2, 8]);

        // Without recursion desired it is not said back; an error has no records.
        let mut plain = asked.clone();
        plain[2] = 0;
        let refused = parse(&plain).unwrap().response(NXDOMAIN, &[], 512);
        assert_eq!(refused[2..8], [0x80, 0x83, 0, 1, 0, 0]);
        assert_eq!(refused.len(), asked.len());
    }

    #[test]
    fn an_answer_that_does_not_fit_a_datagram_says_so_and_fits() {
        let many: Vec<Ipv4Addr> = (0..40).map(|n| Ipv4Addr::new(198, 51, 100, n)).collect();
        // 12 + 22 + 32 × 16 = 546 bytes: more than a datagram without EDNS takes.
        let q = parse(&query(1, "many.example.test", TYPE_A, None)).unwrap();
        assert_eq!(q.udp_limit(), 512);
        let cut = q.response(NOERROR, &many, q.udp_limit());
        assert!(cut.len() <= 512);
        assert_eq!(cut[2..8], [0x83, 0x80, 0, 1, 0, 0], "not marked as cut short, or records left in it");
        // Over TCP it is whole — as whole as an answer is made: 32 addresses.
        let whole = q.response(NOERROR, &many, 65535);
        assert_eq!((whole[2..8].to_vec(), whole.len()), (vec![0x81, 0x80, 0, 1, 0, 32], 12 + q.question.len() + 32 * 16));

        // A device that takes more is given more, in one packet of the tunnel, and is
        // told what is taken here. A size below 512 is not believed.
        let q = parse(&query(1, "many.example.test", TYPE_A, Some(4096))).unwrap();
        assert_eq!((q.edns, q.udp_limit()), (Some(4096), 1232));
        let roomy = q.response(NOERROR, &many, q.udp_limit());
        assert_eq!(roomy[2..12], [0x81, 0x80, 0, 1, 0, 32, 0, 0, 0, 1]);
        assert_eq!(roomy[roomy.len() - 11..], [0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(parse(&query(1, "a.test", TYPE_A, Some(100))).unwrap().udp_limit(), 512);
    }

    #[test]
    fn what_is_not_one_written_out_question_is_not_a_query() {
        let good = query(7, "a.example.test", TYPE_A, None);
        assert!(parse(&good).is_some());
        // Cut anywhere, it is nothing.
        for len in 0..good.len() {
            assert_eq!(parse(&good[..len]), None, "{len} bytes of a query were read as one");
        }
        // An answer; no question; two questions.
        for (at, value) in [(2, 0x81), (5, 0), (5, 2)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert_eq!(parse(&bad), None);
        }
        // A pointer for a name — to itself, to the header, to behind the end.
        for target in [12u8, 0, 200] {
            let mut bad = good[..HEADER].to_vec();
            bad.extend_from_slice(&[0xc0, target, 0, 1, 0, 1]);
            assert_eq!(parse(&bad), None, "a pointer to {target} was followed");
        }
        // A pointer after a label, back to that label: the loop a resolver must not walk.
        let mut bad = good[..HEADER].to_vec();
        bad.extend_from_slice(&[1, b'a', 0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(parse(&bad), None);
        // A label of 64 bytes and more (the two kinds of length that were never used).
        for len in [64u8, 0x80, 0xbf] {
            let mut bad = good[..HEADER].to_vec();
            bad.push(len);
            bad.extend(std::iter::repeat_n(b'a', usize::from(len)));
            bad.extend_from_slice(&[0, 0, 1, 0, 1]);
            assert_eq!(parse(&bad), None, "a label of {len} bytes was read");
        }
        // A name of more than 255 bytes, of labels that are each allowed.
        let label = "a".repeat(63);
        let long = [label.as_str(); 4].join(".");
        assert_eq!(parse(&query(1, &long, TYPE_A, None)), None);
        let fits = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(parse(&query(1, &fits, TYPE_A, None)).unwrap().name.len(), 253);

        // Bytes a host name does not have are read, and marked: such a name is not asked for.
        let odd = parse(&query(1, "a b.te\u{7f}st", TYPE_A, None)).unwrap();
        assert_eq!((odd.name.as_str(), odd.askable), ("a?b.te?st", false));
        assert!(!parse(&query(1, "", TYPE_A, None)).unwrap().askable, "the root is not a host");
        // An EDNS record that is cut short is not believed; the query is still one.
        let mut short = query(1, "a.test", TYPE_A, Some(4096));
        short.truncate(short.len() - 1);
        assert_eq!(parse(&short).unwrap().edns, None);
    }

    #[test]
    fn rubbish_is_read_without_a_panic_and_without_much_work() {
        let mut dice = Dice(0x00c0_ffee_d15e_a5e5);
        let started = Instant::now();
        let good = query(7, "www.example.test", TYPE_A, Some(1232));
        let (mut read, mut answered) = (0u32, 0u32);
        for round in 0..200_000u32 {
            let mut packet = match round % 4 {
                // Random bytes of a random length.
                0 => (0..dice.next() % 600).map(|_| dice.next() as u8).collect::<Vec<u8>>(),
                // A header that says "one question", then random bytes.
                1 => {
                    let mut packet = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
                    packet.extend((0..dice.next() % 400).map(|_| dice.next() as u8));
                    packet
                }
                // A good query with a few bytes changed.
                2 => {
                    let mut packet = good.clone();
                    for _ in 0..1 + dice.next() % 4 {
                        let at = (dice.next() % packet.len() as u64) as usize;
                        packet[at] = dice.next() as u8;
                    }
                    packet
                }
                // Nothing but pointers and lengths after the header.
                _ => {
                    let mut packet = good[..HEADER].to_vec();
                    packet.extend((0..dice.next() % 300).map(|_| [0xc0, 0x0c, 0xff, 0x3f, 0x40, 0x00][(dice.next() % 6) as usize]));
                    packet
                }
            };
            if dice.next() % 8 == 0 {
                packet.truncate((dice.next() % (packet.len() as u64 + 1)) as usize);
            }
            if let Some(q) = parse(&packet) {
                read += 1;
                assert!(q.name.len() <= 253 && q.question.len() <= 255 + 4, "{q:?}");
                // Whatever was read can be answered, within the limit, as an answer to it.
                for (rcode, addresses) in [(NOERROR, vec![Ipv4Addr::LOCALHOST; 40]), (NOTIMP, Vec::new())] {
                    let answer = q.response(rcode, &addresses, q.udp_limit());
                    assert!(answer.len() <= q.udp_limit() && answer[..2] == packet[..2] && answer[2] & 0x80 != 0);
                    answered += 1;
                }
            }
        }
        // The changed queries were mostly still queries: the loop did look at something.
        assert!(read > 10_000 && answered == 2 * read, "{read} read, {answered} answered");
        assert!(started.elapsed() < Duration::from_secs(20), "reading rubbish took {:?}", started.elapsed());
    }

    #[test]
    fn the_last_ten_thousand_addresses_are_remembered_per_peer() {
        let names = Names::default();
        let (phone, tablet) = (peer(1), peer(2));
        let address = |n: u32| Ipv4Addr::from(0x0b00_0000 + n);
        let name = |n: u32| -> Arc<str> { Arc::from(format!("host{n}.test")) };
        for n in 0..MAX_NAMES as u32 {
            names.remember(phone, address(n), &name(n));
        }
        assert_eq!((names.len(phone), names.get(phone, address(0)).as_deref()), (MAX_NAMES, Some("host0.test")));
        // One more: the oldest goes. Another peer's names are its own.
        names.remember(phone, address(MAX_NAMES as u32), &name(77_777));
        assert_eq!((names.len(phone), names.get(phone, address(0)), names.get(phone, address(1)).as_deref()), (MAX_NAMES, None, Some("host1.test")));
        assert_eq!((names.get(tablet, address(1)), names.len(tablet)), (None, 0));
        // An address asked for again under another name has that name, and is new again:
        // it outlives the ones that came between.
        names.remember(phone, address(1), &name(999_999));
        names.remember(phone, address(2_000_000), &name(5));
        assert_eq!(names.get(phone, address(1)).as_deref(), Some("host999999.test"));
        assert_eq!((names.get(phone, address(2)), names.len(phone)), (None, MAX_NAMES));
        // The same few addresses a million times over: nothing grows.
        for round in 0..1_000_000u32 {
            names.remember(tablet, address(round % 3), &name(round % 3));
        }
        assert_eq!(names.len(tablet), 3);
        assert!(names.lock().get(&tablet).unwrap().order.len() <= 2 * MAX_NAMES + 1);
        names.forget(|peer| *peer == tablet);
        assert_eq!((names.len(tablet), names.len(phone)), (0, MAX_NAMES));
    }

    #[tokio::test]
    async fn a_peer_is_answered_two_hundred_times_a_second_and_no_more() {
        let dns = Dns::new();
        let asked = Arc::new(AtomicU64::new(0));
        let counted = asked.clone();
        dns.set_resolver(Arc::new(move |_: &str| {
            counted.fetch_add(1, Ordering::SeqCst);
            Lookup::Found(vec![Ipv4Addr::new(192, 0, 2, 1)])
        }));
        let (mut taken, mut dropped) = (0u64, 0u64);
        for n in 0..1000u16 {
            match dns.take(peer(1), &query(n, "busy.test", TYPE_A, None), false) {
                Step::Lookup(pending) => {
                    pending.answer().await;
                    taken += 1;
                }
                Step::Reply(_) => panic!("answered without asking"),
                Step::Drop => dropped += 1,
            }
        }
        // (The loop takes a moment, in which a few more may have become due.)
        assert!((200..=260).contains(&taken) && taken + dropped == 1000, "{taken} taken, {dropped} dropped");
        assert_eq!(asked.load(Ordering::SeqCst), taken);
        assert_eq!((dns.answered.load(Ordering::Relaxed), dns.dropped.load(Ordering::Relaxed)), (taken, dropped));
        // Another peer is not held up by this one.
        assert!(matches!(dns.take(peer(2), &query(1, "busy.test", TYPE_A, None), false), Step::Lookup(_)));
    }

    #[tokio::test]
    async fn only_so_many_questions_are_with_the_resolver_at_once() {
        let dns = Dns::new();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = Mutex::new(held);
        dns.set_resolver(Arc::new(move |_: &str| {
            let _ = held.lock().unwrap().recv_timeout(Duration::from_secs(10));
            Lookup::NoSuchName
        }));
        // Each peer asks once: nobody is over their own rate.
        let mut waiting = Vec::new();
        for n in 0..MAX_LOOKUPS as u8 {
            match dns.take(peer(n), &query(1, "slow.test", TYPE_A, None), false) {
                Step::Lookup(pending) => waiting.push(tokio::spawn(pending.answer())),
                _ => panic!("lookup {n} was not begun"),
            }
        }
        // One more is told at once that it cannot be answered now.
        match dns.take(peer(200), &query(9, "slow.test", TYPE_A, None), false) {
            Step::Reply(answer) => assert_eq!(answer[3] & 0x0f, SERVFAIL),
            _ => panic!("a lookup beyond the bound was begun, or dropped"),
        }
        drop(release);
        for answer in waiting {
            assert_eq!(answer.await.unwrap()[3] & 0x0f, NXDOMAIN);
        }
        assert!(matches!(dns.take(peer(201), &query(9, "slow.test", TYPE_A, None), false), Step::Lookup(_)));
    }
}
