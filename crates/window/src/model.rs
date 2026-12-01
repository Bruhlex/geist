//! What the window shows of a session, without anything of the toolkit in it: the entries
//! of the index, the rows of the two views, the filter.
//!
//! The model is built from `index.jsonl` and from nothing else, line by line
//! ([`Model::apply_line`]): [`Model::open`] reads the file, a live run hands over each line
//! as the proxy writes it (see `feed`). Applying a line twice changes nothing, and a line
//! never takes back what a later one said, so the file may be read again at any time
//! ([`Model::heal`]) without the window losing its place.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use geist_core::marks::{self, Marks};

/// The outcome of an exchange that has begun and not ended.
pub const IN_FLIGHT: &str = "in flight";

/// One exchange or tunnel, as the list shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub seq: u64,
    /// The client connection it came on, when the session recorded connections.
    pub conn: Option<u64>,
    /// The peer, `ip:port`.
    pub client: String,
    /// The name of the program that owns the client connection, once known.
    pub process: Option<String>,
    /// That program's process id.
    pub pid: Option<u32>,
    /// The device it came from, when the client is a WireGuard peer: the peer's name.
    pub peer: Option<String>,
    pub host: String,
    /// `CONNECT` for a tunnel.
    pub method: String,
    pub url: String,
    /// The URL from its path on; for a tunnel, the host.
    pub path: String,
    /// `None` while no response head has come, and for a tunnel.
    pub status: Option<u16>,
    /// `HTTP/1.1`, `HTTP/2.0`; `tunnel` for a tunnel.
    pub proto: String,
    /// What the site was shown: the connection's identity once it is known (`mirrored`,
    /// `nearest:chrome_149`, …), until then what the proxy was set to.
    pub identity: String,
    /// When it began, as the index tells it (RFC 3339).
    pub start: String,
    pub took_ms: Option<u64>,
    pub req_bytes: u64,
    pub res_bytes: u64,
    /// `complete`, `incomplete`, `in flight`, `failed: <why>`; `tunnel: <reason>`.
    pub outcome: String,
    /// It was upgraded to a WebSocket and its frames are on record.
    pub ws: bool,
    pub in_flight: bool,
    /// The rules that touched it, by id (`block#0`, `rewrite#2`, `no_caching`), as its
    /// line of the index names them. Empty when none did, and until it has ended.
    pub rules: Vec<String>,
    /// It came from the browser the proxy launched ([`LAUNCHED_BROWSER`]).
    pub browser: bool,
}

/// What the client node of the browser the proxy launched says: its connections are that
/// browser's whichever of its processes holds them (`via` `browser` or `h3` on their line).
pub const LAUNCHED_BROWSER: &str = "Launched browser";

/// Where a breakpoint holds an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HoldPhase {
    /// Before the request leaves: the site has seen nothing of it.
    Request,
    /// Before the response is delivered: the client has seen nothing of it.
    Response,
}

impl HoldPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            HoldPhase::Request => "request",
            HoldPhase::Response => "response",
        }
    }

    pub fn of(text: &str) -> Option<HoldPhase> {
        match text {
            "request" => Some(HoldPhase::Request),
            "response" => Some(HoldPhase::Response),
            _ => None,
        }
    }
}

/// An exchange that is held at a breakpoint, as the index says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldMark {
    /// What the proxy resumes or aborts it by.
    pub id: u64,
    pub phase: HoldPhase,
}

impl Entry {
    /// `h3`, `h2`, `h1`, or the protocol as recorded when it is none of these.
    pub fn proto_short(&self) -> &str {
        match self.proto.as_str() {
            "HTTP/3" => "h3",
            "HTTP/2.0" | "HTTP/2" => "h2",
            "HTTP/1.1" | "HTTP/1.0" => "h1",
            other => other,
        }
    }

    /// It did not go well: an error status, or it failed.
    pub fn is_error(&self) -> bool {
        self.status.is_some_and(|status| status >= 400) || self.outcome.starts_with("failed")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum View {
    /// Client, then host, then the exchanges.
    Structure,
    /// In the order they began.
    #[default]
    Sequence,
}

/// One line of the list.
#[derive(Debug, Clone, PartialEq)]
pub enum Row {
    /// A program, a device (a WireGuard peer: `device`), or an address.
    Client { key: String, label: String, count: usize, open: bool, device: bool, browser: bool },
    Host { key: String, host: String, count: usize, open: bool },
    Entry { seq: u64, depth: u8 },
}

/// One term of a filter.
#[derive(Debug, Clone, PartialEq)]
enum Test {
    /// In method, URL, status or process.
    Text(String),
    Host(String),
    Status(u16),
    /// `4xx`: the hundreds digit.
    StatusClass(u16),
    Method(String),
    Proto(String),
    Bookmarked,
    Struck,
    Ws,
    Error,
    /// A rule touched it.
    Ruled,
    /// It is held at a breakpoint now.
    Held,
    /// `rule:block`: a rule of that list touched it; `rule:rewrite#2`: that rule did.
    Rule(String),
    /// `peer:iphone`: it came from a device whose name holds that.
    Peer(String),
    /// It came from a device (a WireGuard peer).
    Device,
    /// It came from the browser the proxy launched.
    Browser,
}

/// What the filter field says: terms separated by spaces, all of which must hold.
///
/// A bare term is looked for in method, URL, status, process and device, whatever the case.
/// `host:`, `status:` (`403`, or a class as `4xx`), `method:`, `proto:` (`h1`, `h2`, `h3`),
/// `peer:` (the device's name, or a part of it) and
/// `is:bookmarked|struck|ws|error|ruled|held|device|browser` look at one thing, and so does `rule:`
/// (the rules that touched an exchange: `rule:block` for any rule of that list,
/// `rule:rewrite#2` for that one); a `-` before a term turns it round. A word with a colon
/// that is none of these is a bare term (URLs have colons).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Filter {
    /// Each with whether it is negated.
    terms: Vec<(Test, bool)>,
}

impl Filter {
    pub fn parse(text: &str) -> Filter {
        let mut terms = Vec::new();
        for word in text.split_whitespace() {
            let (negated, word) = match word.strip_prefix('-') {
                Some(rest) if !rest.is_empty() => (true, rest),
                _ => (false, word),
            };
            // As the entries are kept for this: ASCII letters whatever their case, anything
            // else as it is written.
            let lower = word.to_ascii_lowercase();
            let test = match lower.split_once(':') {
                Some(("host", value)) if !value.is_empty() => Test::Host(value.to_string()),
                Some(("method", value)) if !value.is_empty() => Test::Method(value.to_string()),
                Some(("proto", value)) if !value.is_empty() => Test::Proto(value.to_string()),
                Some(("status", value)) => match status_test(value) {
                    Some(test) => test,
                    None => Test::Text(lower),
                },
                Some(("is", "bookmarked")) => Test::Bookmarked,
                Some(("is", "struck")) => Test::Struck,
                Some(("is", "ws")) => Test::Ws,
                Some(("is", "error")) => Test::Error,
                Some(("is", "ruled")) => Test::Ruled,
                Some(("is", "held")) => Test::Held,
                Some(("is", "device")) => Test::Device,
                Some(("is", "browser")) => Test::Browser,
                Some(("rule", value)) if !value.is_empty() => Test::Rule(value.to_string()),
                Some(("peer", value)) if !value.is_empty() => Test::Peer(value.to_string()),
                _ => Test::Text(lower),
            };
            terms.push((test, negated));
        }
        Filter { terms }
    }

    /// Nothing is asked for: everything passes.
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    fn holds(&self, slot: &Slot, marks: &Marks, held: &BTreeMap<u64, HeldMark>) -> bool {
        let e = &slot.entry;
        self.terms.iter().all(|(test, negated)| {
            let holds = match test {
                Test::Text(text) => slot.hay.contains(text.as_str()),
                Test::Host(host) => contains_ignoring_case(&e.host, host),
                Test::Status(status) => e.status == Some(*status),
                Test::StatusClass(class) => e.status.is_some_and(|status| status / 100 == *class),
                Test::Method(method) => e.method.eq_ignore_ascii_case(method),
                Test::Proto(proto) => e.proto_short() == proto || contains_ignoring_case(&e.proto, proto),
                Test::Bookmarked => marks.entries.get(&e.seq).is_some_and(|mark| mark.bookmark),
                Test::Struck => marks.entries.get(&e.seq).is_some_and(|mark| mark.strike),
                Test::Ws => e.ws,
                Test::Error => e.is_error(),
                Test::Ruled => !e.rules.is_empty(),
                Test::Held => held.contains_key(&e.seq),
                // A rule's id is its list and its place; a switch's is its name alone.
                Test::Rule(wanted) => e.rules.iter().any(|id| id == wanted || (!wanted.contains('#') && id.split('#').next() == Some(wanted.as_str()))),
                Test::Peer(name) => e.peer.as_deref().is_some_and(|peer| contains_ignoring_case(peer, name)),
                Test::Device => e.peer.is_some(),
                Test::Browser => e.browser,
            };
            holds != *negated
        })
    }
}

/// `403` or `4xx`.
fn status_test(value: &str) -> Option<Test> {
    if let Some(class) = value.strip_suffix("xx") {
        return class.parse().ok().filter(|class| (1..=5).contains(class)).map(Test::StatusClass);
    }
    value.parse().ok().map(Test::Status)
}

/// `needle` is lower case already.
fn contains_ignoring_case(text: &str, needle: &str) -> bool {
    text.to_ascii_lowercase().contains(needle)
}

/// A line of `index.jsonl`, of whatever kind: only what the model reads of it.
#[derive(Deserialize)]
struct Line<'a> {
    #[serde(borrow)]
    kind: Cow<'a, str>,
    seq: Option<u64>,
    #[serde(borrow)]
    t: Option<Cow<'a, str>>,
    #[serde(borrow)]
    client: Option<Cow<'a, str>>,
    #[serde(borrow)]
    host: Option<Cow<'a, str>>,
    #[serde(borrow)]
    method: Option<Cow<'a, str>>,
    #[serde(borrow)]
    url: Option<Cow<'a, str>>,
    status: Option<u16>,
    ms: Option<u64>,
    req_bytes: Option<u64>,
    res_bytes: Option<u64>,
    #[serde(borrow)]
    proto: Option<Cow<'a, str>>,
    #[serde(borrow)]
    upstream: Option<Cow<'a, str>>,
    conn: Option<u64>,
    #[serde(borrow)]
    err: Option<Cow<'a, str>>,
    #[serde(default)]
    incomplete: bool,
    // A tunnel's.
    #[serde(borrow)]
    reason: Option<Cow<'a, str>>,
    up_bytes: Option<u64>,
    down_bytes: Option<u64>,
    // A connection's. `via` is how its client came: a word (a tunnel's upstream proxy),
    // or for a WireGuard peer `{"kind":"wireguard","peer":"iPhone"}`.
    process: Option<ProcessOf<'a>>,
    via: Option<serde_json::Value>,
    #[serde(borrow)]
    identity: Option<Cow<'a, str>>,
    // A WebSocket's (`open`, `close`), and the recording switch's.
    #[serde(borrow)]
    event: Option<Cow<'a, str>>,
    on: Option<bool>,
    // The rules that touched an exchange; a hold's number and where it holds.
    #[serde(borrow, default)]
    rules: Vec<Cow<'a, str>>,
    id: Option<u64>,
    #[serde(borrow)]
    phase: Option<Cow<'a, str>>,
    // A UDP flow of a device's that was forwarded, not intercepted: its device and its
    // numbers. Not an exchange.
    #[serde(borrow)]
    peer: Option<Cow<'a, str>>,
    packets_out: Option<u64>,
    packets_in: Option<u64>,
    bytes_out: Option<u64>,
    bytes_in: Option<u64>,
}

#[derive(Deserialize)]
struct ProcessOf<'a> {
    pid: u32,
    #[serde(borrow)]
    name: Cow<'a, str>,
}

/// Reads the line of an exchange or a tunnel as the core writes it, several times faster
/// than a JSON parser does: the keys in the order they are written, nothing nested, no
/// escape in any string. `None` for every line that is not so (a quote or a backslash in
/// a URL, a brace anywhere, another kind of line, keys in another order): such a line is
/// read as JSON. Both ways give the same.
///
/// This is what lets a session of a hundred thousand exchanges open in well under a
/// second in a build that is not optimised.
fn flat(line: &str) -> Option<Line<'_>> {
    // With no backslash in the line no string holds a quote, and with one brace at
    // either end there is one object: every `"key":` at the cursor is a key.
    let inner = line.strip_prefix('{')?.strip_suffix('}')?;
    // (Looked for one at a time: that is the search the standard library has fast.)
    if inner.find('\\').is_some() || inner.find('{').is_some() || inner.find('}').is_some() {
        return None;
    }
    let mut fields = Fields { rest: inner };
    let seq = fields.number("\"seq\":")?;
    let t = fields.text(",\"t\":\"")?;
    let kind = fields.text(",\"kind\":\"")?;
    let client = fields.text(",\"client\":\"")?;
    let host = fields.text(",\"host\":\"")?;
    let mut line = Line {
        kind: Cow::Borrowed(kind),
        seq: Some(seq),
        t: Some(Cow::Borrowed(t)),
        client: Some(Cow::Borrowed(client)),
        host: Some(Cow::Borrowed(host)),
        method: None,
        url: None,
        status: None,
        ms: None,
        req_bytes: None,
        res_bytes: None,
        proto: None,
        upstream: None,
        conn: None,
        err: None,
        incomplete: false,
        reason: None,
        up_bytes: None,
        down_bytes: None,
        process: None,
        via: None,
        identity: None,
        event: None,
        on: None,
        rules: Vec::new(),
        id: None,
        phase: None,
        peer: None,
        packets_out: None,
        packets_in: None,
        bytes_out: None,
        bytes_in: None,
    };
    match kind {
        "begin" | "http" => {
            if kind == "http" {
                fields.text(",\"role\":\"")?;
            }
            line.method = Some(Cow::Borrowed(fields.text(",\"method\":\"")?));
            line.url = Some(Cow::Borrowed(fields.text(",\"url\":\"")?));
            if kind == "http" {
                line.status = Some(u16::try_from(fields.number(",\"status\":")?).ok()?);
                line.ms = Some(fields.number(",\"ms\":")?);
                line.req_bytes = Some(fields.number(",\"req_bytes\":")?);
                line.res_bytes = Some(fields.number(",\"res_bytes\":")?);
            }
            line.proto = Some(Cow::Borrowed(fields.text(",\"proto\":\"")?));
            line.upstream = Some(Cow::Borrowed(fields.text(",\"upstream\":\"")?));
            line.conn = fields.number(",\"conn\":");
            let _ = fields.number(",\"stream\":");
            if kind == "http" {
                fields.text(",\"file\":\"")?;
            }
            fields.text(",\"raw\":\"")?;
            line.err = fields.text(",\"err\":\"").map(Cow::Borrowed);
            if let Some(rest) = fields.rest.strip_prefix(",\"incomplete\":true") {
                (line.incomplete, fields.rest) = (true, rest);
            }
            // The rules that touched it: ids, which hold no quote and no comma.
            if let Some(ids) = fields.rest.strip_prefix(",\"rules\":[\"").and_then(|rest| rest.strip_suffix("\"]")) {
                line.rules = ids.split("\",\"").map(Cow::Borrowed).collect();
                if line.rules.iter().any(|id| id.contains(['"', ',', '[', ']'])) {
                    return None;
                }
                fields.rest = "";
            }
            // Anything else after these is something this reader does not know.
            fields.rest.is_empty().then_some(line)
        }
        "tunnel" => {
            line.reason = Some(Cow::Borrowed(fields.text(",\"reason\":\"")?));
            line.conn = fields.number(",\"conn\":");
            line.up_bytes = Some(fields.number(",\"up_bytes\":")?);
            line.down_bytes = Some(fields.number(",\"down_bytes\":")?);
            line.ms = Some(fields.number(",\"ms\":")?);
            let _ = fields.text(",\"via\":\"");
            fields.rest.is_empty().then_some(line)
        }
        _ => None,
    }
}

/// What is left of a line being read by [`flat`].
struct Fields<'a> {
    rest: &'a str,
}

impl<'a> Fields<'a> {
    /// The string after `key` (which ends with the string's opening quote), when `key` is
    /// what comes next.
    fn text(&mut self, key: &str) -> Option<&'a str> {
        let rest = self.rest.strip_prefix(key)?;
        let end = rest.find('"')?;
        self.rest = &rest[end + 1..];
        Some(&rest[..end])
    }

    /// The number after `key`, when `key` is what comes next.
    fn number(&mut self, key: &str) -> Option<u64> {
        let rest = self.rest.strip_prefix(key)?;
        let end = rest.as_bytes().iter().position(|byte| !byte.is_ascii_digit()).unwrap_or(rest.len());
        let number = rest[..end].parse().ok()?;
        self.rest = &rest[end..];
        Some(number)
    }
}

/// What a `conn` line told about a client connection.
#[derive(Debug, Clone, Default, PartialEq)]
struct Conn {
    process: Option<(u32, String)>,
    identity: Option<String>,
    /// The device it came from, when its client is a WireGuard peer.
    peer: Option<String>,
    /// The program's or the device's place in `Model::groups`, when one is known.
    group: Option<u32>,
    /// The browser the proxy launched: its line says `via` `browser` or `h3`.
    browser: bool,
}

/// A client the structure view groups by.
#[derive(Debug, Clone, PartialEq)]
struct Group {
    /// What tells it from every other: the label, or for a device `device:` and its name
    /// (a device may be called what an address or a program is).
    key: String,
    /// What its node says.
    label: String,
    /// A device: a WireGuard peer, named after it.
    device: bool,
    /// The browser the proxy launched.
    browser: bool,
}

/// What the UDP flows of one device carried that were forwarded and not intercepted, as
/// the index's `udp` lines say when each flow has gone quiet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpTotal {
    pub flows: u64,
    pub packets_out: u64,
    pub packets_in: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

/// An entry and what is kept beside it to answer quickly.
#[derive(Debug, Clone)]
struct Slot {
    entry: Entry,
    /// Method, URL, status and process with ASCII letters in lower case: what a bare filter
    /// term is looked for in.
    hay: String,
    /// What the structure view files it under, as a place in `Model::groups`: the program,
    /// or the client's address.
    group: u32,
}

/// What a bare filter term is looked for in.
fn hay_of(e: &Entry) -> String {
    let process = e.process.as_deref().or(e.peer.as_deref()).unwrap_or_default();
    let mut hay = String::with_capacity(e.method.len() + e.url.len() + process.len() + 6);
    hay.push_str(&e.method);
    hay.push(' ');
    hay.push_str(&e.url);
    if let Some(status) = e.status {
        hay.push(' ');
        hay.push_str(&status.to_string());
    }
    if !process.is_empty() {
        hay.push(' ');
        hay.push_str(process);
    }
    hay.make_ascii_lowercase();
    hay
}

/// `ip:port` without the port; `[::1]:50000` gives `::1`.
fn address_of(client: &str) -> &str {
    match client.rsplit_once(':') {
        Some((address, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            address.strip_prefix('[').and_then(|a| a.strip_suffix(']')).unwrap_or(address)
        }
        _ => client,
    }
}

/// The URL from its path on.
fn path_of(url: &str) -> &str {
    let rest = match url.find("://") {
        Some(at) => &url[at + 3..],
        None => return url,
    };
    match rest.find(['/', '?']) {
        Some(at) => &rest[at..],
        None => "/",
    }
}

/// The number of the exchange whose beginning `line` is, told from how the core writes
/// such a line (`{"seq":N,"t":"…","kind":"begin",…`) without reading the rest of it. A
/// beginning written any other way is not recognised here and is read like every line.
fn beginning(line: &str) -> Option<u64> {
    let rest = line.strip_prefix("{\"seq\":")?;
    let (seq, rest) = rest.split_once(',')?;
    let rest = rest.strip_prefix("\"t\":\"")?;
    let (_, rest) = rest.split_once('"')?;
    rest.starts_with(",\"kind\":\"begin\",").then(|| seq.parse().ok())?
}

pub struct Model {
    dir: PathBuf,
    /// In `seq` order.
    slots: Vec<Slot>,
    conns: HashMap<u64, Conn>,
    /// The exchanges of connections whose line has not come yet, by connection: what that
    /// line will have to be told to.
    unnamed: HashMap<u64, Vec<u64>>,
    /// The clients the structure view groups by, in the order they were first seen: a
    /// program as `Name (pid N)`, a device by its name, anything else by its address
    /// without the port.
    groups: Vec<Group>,
    /// By their keys.
    group_at: HashMap<String, u32>,
    /// The devices' tunnel addresses (without a port), as their connections' lines named
    /// them, each with the device's group: what a connection of a device that has no line
    /// (plain HTTP) is filed under.
    peer_at: HashMap<String, u32>,
    /// What the devices' UDP flows carried, by device, and the `udp` lines that are
    /// counted in it (by a hash of the line: a line read twice counts once).
    udp: HashMap<String, UdpTotal>,
    udp_seen: HashSet<u64>,
    /// The exchanges a `ws` line was seen for: such a line can come before the model has
    /// the exchange.
    ws: HashSet<u64>,
    /// The exchanges a breakpoint holds now, as the index says: from a hold's `hit` to
    /// whatever ended it.
    held: BTreeMap<u64, HeldMark>,
    /// The holds that have ended, by exchange and number: a beginning said again after its
    /// end (the feed and the file both have the lines) marks nothing.
    ended: HashSet<(u64, u64)>,
    /// How the last hold of an exchange ended: its number and `resumed`, `edited`,
    /// `aborted` or `timeout`.
    released: HashMap<u64, (u64, &'static str)>,
    /// Nothing can be held here: a session nobody records into.
    holds_nothing: bool,
    /// Counts every beginning and end of a hold.
    holds_version: u64,
    /// The nodes of the structure view that are folded away, by their row's key.
    closed: HashSet<String>,
    /// Everything up to this number is hidden ([`Model::clear`]).
    cleared: u64,
    marks: Marks,
    version: u64,
    stopped: bool,
    recording: bool,
}

impl Model {
    /// No session: nothing to show, and nothing on the disk behind it.
    pub fn empty() -> Model {
        Model {
            dir: PathBuf::new(),
            slots: Vec::new(),
            conns: HashMap::new(),
            unnamed: HashMap::new(),
            groups: Vec::new(),
            group_at: HashMap::new(),
            peer_at: HashMap::new(),
            udp: HashMap::new(),
            udp_seen: HashSet::new(),
            ws: HashSet::new(),
            held: BTreeMap::new(),
            ended: HashSet::new(),
            released: HashMap::new(),
            holds_nothing: false,
            holds_version: 0,
            closed: HashSet::new(),
            cleared: 0,
            marks: Marks::default(),
            version: 0,
            stopped: false,
            recording: true,
        }
    }

    /// The session in `dir` as its index tells it now. The directory may still be being
    /// recorded into: a last line cut short is left for the next reading.
    pub fn open(dir: &Path) -> io::Result<Model> {
        let mut model = Model { dir: dir.to_path_buf(), ..Model::empty() };
        model.heal()?;
        model.marks = marks::load(dir);
        Ok(model)
    }

    /// Reads the index from the disk again and applies every line of it: what the feed
    /// could not deliver is there. What is folded, cleared and marked stays as it is.
    pub fn heal(&mut self) -> io::Result<()> {
        let index = std::fs::read(self.dir.join("index.jsonl"))
            .map_err(|e| io::Error::new(e.kind(), format!("{} is not a session: index.jsonl: {e}", self.dir.display())))?;
        // Without its end the last line is one the proxy is in the middle of writing.
        let whole = index.iter().rposition(|&byte| byte == b'\n').map_or(0, |at| at + 1);
        let index = String::from_utf8_lossy(&index[..whole]);
        // Most lines of a session are an exchange's beginning followed, somewhere, by its
        // end, which says everything the beginning said. The beginnings are therefore set
        // aside unread, and only those are read whose exchange has no end in the file.
        let mut beginnings: Vec<(u64, &str)> = Vec::new();
        for line in index.lines() {
            match beginning(line) {
                Some(seq) => beginnings.push((seq, line)),
                None => self.apply_line(line),
            }
        }
        for (seq, line) in beginnings {
            if self.position(seq).is_err() {
                self.apply_line(line);
            }
        }
        self.version += 1;
        Ok(())
    }

    /// The session's directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// One line of the index, as the proxy wrote it. A line that cannot be read, or of a
    /// kind this version does not know, changes nothing.
    pub fn apply_line(&mut self, index_line: &str) {
        let line = match flat(index_line) {
            Some(line) => line,
            None => match serde_json::from_str::<Line>(index_line) {
                Ok(line) => line,
                Err(_) => return,
            },
        };
        match &*line.kind {
            "begin" | "http" | "tunnel" => self.apply_entry(&line),
            "conn" => self.apply_conn(&line),
            // `open` or `close`: either says the exchange is a WebSocket.
            "ws" if line.event.is_some() => {
                let Some(seq) = line.seq else { return };
                if self.ws.insert(seq)
                    && let Ok(at) = self.position(seq)
                {
                    self.slots[at].entry.ws = true;
                    self.version += 1;
                }
            }
            "recording" => {
                if let Some(on) = line.on
                    && self.recording != on
                {
                    self.recording = on;
                    self.version += 1;
                }
            }
            "breakpoint" => self.apply_hold(&line),
            // A device's UDP that was forwarded: no exchange, never a line of the list; what
            // it carried is counted for its device.
            "udp" => self.apply_udp(index_line, &line),
            _ => {}
        }
    }

    fn apply_udp(&mut self, index_line: &str, line: &Line) {
        let Some(peer) = line.peer.as_deref() else { return };
        let mut hash = std::hash::DefaultHasher::new();
        std::hash::Hash::hash(index_line, &mut hash);
        if !self.udp_seen.insert(std::hash::Hasher::finish(&hash)) {
            return;
        }
        let total = self.udp.entry(peer.to_string()).or_default();
        total.flows += 1;
        total.packets_out += line.packets_out.unwrap_or(0);
        total.packets_in += line.packets_in.unwrap_or(0);
        total.bytes_out += line.bytes_out.unwrap_or(0);
        total.bytes_in += line.bytes_in.unwrap_or(0);
    }

    /// What the UDP flows of device `peer` carried that were forwarded and not read, as far
    /// as the index says (a flow is said when it has gone quiet).
    pub fn udp(&self, peer: &str) -> Option<UdpTotal> {
        self.udp.get(peer).copied()
    }

    /// A hold at a breakpoint beginning (`hit`) or ending (`resumed`, `edited`, `aborted`,
    /// `timeout`). The exchange it names stays as it is, in flight until its own line
    /// says how it ended; what changes is whether it is marked as held.
    fn apply_hold(&mut self, line: &Line) {
        let (Some(seq), Some(id), Some(phase)) = (line.seq, line.id, line.phase.as_deref().and_then(HoldPhase::of)) else { return };
        let ended = match line.event.as_deref() {
            Some("hit") => {
                let mark = HeldMark { id, phase };
                if self.holds_nothing || self.stopped || self.ended.contains(&(seq, id)) || self.held.get(&seq) == Some(&mark) {
                    return;
                }
                self.held.insert(seq, mark);
                self.version += 1;
                self.holds_version += 1;
                return;
            }
            Some("resumed") => "resumed",
            Some("edited") => "edited",
            Some("aborted") => "aborted",
            Some("timeout") => "timeout",
            _ => return,
        };
        if !self.ended.insert((seq, id)) {
            return;
        }
        self.released.insert(seq, (id, ended));
        // Only the hold that ended: the exchange may be held again already, at its response.
        if self.held.get(&seq).is_some_and(|mark| mark.id == id) {
            self.held.remove(&seq);
        }
        self.version += 1;
        self.holds_version += 1;
    }

    /// Changes whenever a hold begins or ends: when whoever shows what is held has to ask
    /// the proxy again.
    pub fn holds_version(&self) -> u64 {
        self.holds_version
    }

    /// The hold exchange `seq` is in now, when it is in one.
    pub fn held(&self, seq: u64) -> Option<&HeldMark> {
        self.held.get(&seq)
    }

    /// How many exchanges are held now.
    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    /// How the last hold of exchange `seq` that ended, ended: its number and `resumed`,
    /// `edited`, `aborted` or `timeout`.
    pub fn released(&self, seq: u64) -> Option<(u64, &'static str)> {
        self.released.get(&seq).copied()
    }

    /// Nothing is held here, whatever the index says: a session that is only read may
    /// have the beginning of a hold whose proxy died before it ended. `false` takes that
    /// back (a proxy is recording into the session).
    pub fn set_holds_nothing(&mut self, nothing: bool) {
        self.holds_nothing = nothing;
        if nothing && !self.held.is_empty() {
            self.held.clear();
            self.version += 1;
        }
    }

    fn position(&self, seq: u64) -> Result<usize, usize> {
        // New entries nearly always come at the end.
        match self.slots.last() {
            Some(last) if last.entry.seq < seq => Err(self.slots.len()),
            Some(last) if last.entry.seq == seq => Ok(self.slots.len() - 1),
            _ => self.slots.binary_search_by_key(&seq, |slot| slot.entry.seq),
        }
    }

    /// The place of a client in `groups`, made when it is new: a program or an address.
    fn group(&mut self, label: &str) -> u32 {
        self.group_of(Group { key: label.to_string(), label: label.to_string(), device: false, browser: false })
    }

    /// The place of device `name` in `groups`, made when it is new.
    fn device_group(&mut self, name: &str) -> u32 {
        self.group_of(Group { key: format!("device:{name}"), label: name.to_string(), device: true, browser: false })
    }

    /// The place of the launched browser in `groups`, made when it is new.
    fn browser_group(&mut self) -> u32 {
        self.group_of(Group { key: "browser:".to_string(), label: LAUNCHED_BROWSER.to_string(), device: false, browser: true })
    }

    fn group_of(&mut self, group: Group) -> u32 {
        if let Some(&at) = self.group_at.get(&group.key) {
            return at;
        }
        let at = self.groups.len() as u32;
        self.group_at.insert(group.key.clone(), at);
        self.groups.push(group);
        at
    }

    /// The device of a group, when it is one.
    fn device_of(&self, group: u32) -> Option<String> {
        self.groups.get(group as usize).filter(|group| group.device).map(|group| group.label.clone())
    }

    fn apply_entry(&mut self, line: &Line) {
        let Some(seq) = line.seq else { return };
        let at = self.position(seq);
        let begin = line.kind == "begin";
        if let Ok(at) = at
            && (begin || !self.slots[at].entry.in_flight)
        {
            // A beginning never takes back an end, and an end is said once: this line
            // has been applied before.
            return;
        }
        let text = |value: &Option<Cow<str>>| value.as_deref().unwrap_or_default().to_string();
        let tunnel = line.kind == "tunnel";
        let host = text(&line.host);
        let url = if tunnel { host.clone() } else { text(&line.url) };
        let known = line.conn.and_then(|conn| self.conns.get(&conn));
        let process = known.and_then(|conn| conn.process.as_ref());
        let mut entry = Entry {
            seq,
            conn: line.conn,
            client: text(&line.client),
            process: process.map(|(_, name)| name.clone()),
            pid: process.map(|(pid, _)| *pid),
            peer: None,
            path: if tunnel { host.clone() } else { path_of(&url).to_string() },
            host,
            method: if tunnel { "CONNECT".to_string() } else { text(&line.method) },
            url,
            status: line.status.filter(|status| *status != 0),
            proto: if tunnel { "tunnel".to_string() } else { text(&line.proto) },
            identity: known.and_then(|conn| conn.identity.clone()).unwrap_or_else(|| text(&line.upstream)),
            start: text(&line.t),
            took_ms: line.ms,
            req_bytes: if tunnel { line.up_bytes } else { line.req_bytes }.unwrap_or(0),
            res_bytes: if tunnel { line.down_bytes } else { line.res_bytes }.unwrap_or(0),
            outcome: match (&line.err, begin, tunnel) {
                (_, true, _) => IN_FLIGHT.to_string(),
                (_, _, true) => format!("tunnel: {}", line.reason.as_deref().unwrap_or_default()),
                (Some(err), _, _) => format!("failed: {err}"),
                (None, _, _) if line.incomplete => "incomplete".to_string(),
                (None, _, _) => "complete".to_string(),
            },
            ws: self.ws.contains(&seq),
            in_flight: begin,
            rules: line.rules.iter().map(|id| id.to_string()).collect(),
            browser: known.is_some_and(|conn| conn.browser),
        };
        // An exchange that has ended is held by nothing.
        if !begin && self.held.remove(&seq).is_some() {
            self.holds_version += 1;
        }
        let (named, group) = (known.is_some(), known.and_then(|conn| conn.group));
        let group = match group {
            Some(group) => group,
            // A device's connection that has no line of its own: the device whose address
            // it comes from, once a line has named it.
            None => match self.peer_at.get(address_of(&entry.client)) {
                Some(&device) => device,
                // One program's connections come from many ports, a phone's too: the
                // address without its port is what they have in common.
                None => self.group(address_of(&entry.client)),
            },
        };
        entry.peer = self.device_of(group);
        if !named
            && at.is_err()
            && let Some(conn) = entry.conn
        {
            self.unnamed.entry(conn).or_default().push(seq);
        }
        let slot = Slot { hay: hay_of(&entry), entry, group };
        match at {
            Ok(at) => self.slots[at] = slot,
            Err(at) => self.slots.insert(at, slot),
        }
        self.version += 1;
    }

    /// A connection's line can come after the first exchanges of the connection: the
    /// program that owns it is looked up beside the traffic, not before it.
    fn apply_conn(&mut self, line: &Line) {
        let Some(id) = line.conn else { return };
        let process = line.process.as_ref().map(|process| (process.pid, process.name.to_string()));
        // A WireGuard peer's line names the device: `{"kind":"wireguard","peer":"iPhone"}`.
        let peer = line.via.as_ref().and_then(|via| via["peer"].as_str()).map(str::to_string);
        // The launched browser's TLS without CONNECT, and its QUIC at the `--h3` listener.
        let browser = line.via.as_ref().and_then(|via| via.as_str()).is_some_and(|via| via == "browser" || via == "h3");
        let group = match (&process, &peer) {
            _ if browser => Some(self.browser_group()),
            (Some((pid, name)), _) => Some(self.group(&format!("{name} (pid {pid})"))),
            (None, Some(peer)) => Some(self.device_group(peer)),
            (None, None) => None,
        };
        if let (Some(device), Some(_), Some(client)) = (group, &peer, line.client.as_deref()) {
            self.learn_device(address_of(client), device);
        }
        let conn = Conn { group, process, identity: line.identity.as_ref().map(|identity| identity.to_string()), peer, browser };
        let seqs: Vec<u64> = match self.conns.get(&id) {
            // Said before.
            Some(known) if *known == conn => return,
            // Said before and differently: every exchange of the connection is told.
            Some(_) => self.slots.iter().filter(|slot| slot.entry.conn == Some(id)).map(|slot| slot.entry.seq).collect(),
            None => self.unnamed.remove(&id).unwrap_or_default(),
        };
        for seq in seqs {
            let Ok(at) = self.position(seq) else { continue };
            let slot = &mut self.slots[at];
            if let Some((pid, name)) = &conn.process {
                slot.entry.process = Some(name.clone());
                slot.entry.pid = Some(*pid);
            }
            if let Some(identity) = &conn.identity {
                slot.entry.identity = identity.clone();
            }
            if let Some(group) = conn.group {
                slot.group = group;
            }
            if conn.peer.is_some() {
                slot.entry.peer = conn.peer.clone();
            }
            slot.entry.browser |= conn.browser;
            slot.hay = hay_of(&slot.entry);
        }
        self.conns.insert(id, conn);
        self.version += 1;
    }

    /// The proxy's devices now, each by name with its tunnel address: an address a
    /// connection line once named another device at (one that was removed, whose address
    /// another has now) is not taken for that device any more. What comes from it is filed
    /// by the address until a line of the device that has it names it. What was filed under
    /// the old name stays there.
    pub fn devices_known(&mut self, devices: &[(String, String)]) {
        let stale: Vec<String> = self
            .peer_at
            .iter()
            .filter(|(address, group)| {
                let name = self.device_of(**group);
                !devices.iter().any(|(holder, at)| at == *address && Some(holder) == name.as_ref())
            })
            .map(|(address, _)| address.clone())
            .collect();
        for address in stale {
            self.peer_at.remove(&address);
        }
    }

    /// A connection's line said that the device of group `device` has tunnel address
    /// `address`: what came from that address without a line of its own (plain HTTP) and
    /// was filed under the address is the device's from now on, and so is what comes.
    fn learn_device(&mut self, address: &str, device: u32) {
        if self.peer_at.insert(address.to_string(), device) == Some(device) {
            return;
        }
        let Some(&by_address) = self.group_at.get(address).filter(|at| !self.groups[**at as usize].device) else { return };
        let name = self.device_of(device);
        for slot in self.slots.iter_mut().filter(|slot| slot.group == by_address) {
            slot.group = device;
            slot.entry.peer = name.clone();
            slot.hay = hay_of(&slot.entry);
        }
        self.version += 1;
    }

    /// The client connections the session has recorded, by their numbers, each with the
    /// program it belongs to and what the site was shown for it.
    pub fn connections(&self) -> Vec<(u64, String)> {
        let mut all: Vec<(u64, String)> = self.conns.iter().map(|(id, conn)| {
            let who = conn.process.as_ref().map(|(_, name)| name.as_str()).or(conn.peer.as_deref()).unwrap_or("unknown program");
            (*id, match &conn.identity {
                Some(identity) => format!("{who} · {identity}"),
                None => who.to_string(),
            })
        }).collect();
        all.sort_unstable_by_key(|(id, _)| *id);
        all
    }

    /// Changes whenever anything the views are built from does.
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn entry(&self, seq: u64) -> Option<&Entry> {
        self.position(seq).ok().map(|at| &self.slots[at].entry)
    }

    /// What is not hidden by [`Model::clear`].
    fn visible(&self) -> &[Slot] {
        let from = self.slots.partition_point(|slot| slot.entry.seq <= self.cleared);
        &self.slots[from..]
    }

    /// How many entries there are to show before any filter.
    pub fn len(&self) -> usize {
        self.visible().len()
    }

    /// The lines of the list.
    pub fn rows(&self, view: View, filter: &Filter) -> Vec<Row> {
        let shown = self.visible().iter().filter(|slot| filter.is_empty() || filter.holds(slot, &self.marks, &self.held));
        match view {
            View::Sequence => shown.map(|slot| Row::Entry { seq: slot.entry.seq, depth: 0 }).collect(),
            View::Structure => self.structure(shown),
        }
    }

    /// Clients and, under each, hosts, both in the order they are first seen among what is
    /// shown; under a host its exchanges in order.
    fn structure<'a>(&self, shown: impl Iterator<Item = &'a Slot>) -> Vec<Row> {
        struct Host<'a> {
            name: &'a str,
            seqs: Vec<u64>,
        }
        struct Client<'a> {
            group: u32,
            hosts: Vec<Host<'a>>,
            host_at: HashMap<&'a str, usize>,
        }
        let mut clients: Vec<Client> = Vec::new();
        let mut client_at: Vec<Option<usize>> = vec![None; self.groups.len()];
        for slot in shown {
            let c = *client_at[slot.group as usize].get_or_insert_with(|| {
                clients.push(Client { group: slot.group, hosts: Vec::new(), host_at: HashMap::new() });
                clients.len() - 1
            });
            let client = &mut clients[c];
            let h = *client.host_at.entry(slot.entry.host.as_str()).or_insert_with(|| {
                client.hosts.push(Host { name: &slot.entry.host, seqs: Vec::new() });
                client.hosts.len() - 1
            });
            client.hosts[h].seqs.push(slot.entry.seq);
        }

        let mut rows = Vec::new();
        for client in &clients {
            let group = &self.groups[client.group as usize];
            let key = format!("client:{}", group.key);
            let open = !self.closed.contains(&key);
            let count = client.hosts.iter().map(|host| host.seqs.len()).sum();
            rows.push(Row::Client { key, label: group.label.clone(), count, open, device: group.device, browser: group.browser });
            if !open {
                continue;
            }
            for host in &client.hosts {
                let key = format!("host:{}/{}", group.key, host.name);
                let open = !self.closed.contains(&key);
                rows.push(Row::Host { key, host: host.name.to_string(), count: host.seqs.len(), open });
                if open {
                    rows.extend(host.seqs.iter().map(|&seq| Row::Entry { seq, depth: 2 }));
                }
            }
        }
        rows
    }

    /// Folds a node of the structure view away, or brings it back. `key` is its row's.
    pub fn toggle(&mut self, key: &str) {
        if !self.closed.remove(key) {
            self.closed.insert(key.to_string());
        }
        self.version += 1;
    }

    /// Hides everything recorded so far. Nothing is deleted: the session's files stay, and
    /// opening the session again shows it all.
    pub fn clear(&mut self) {
        self.cleared = self.slots.last().map_or(self.cleared, |slot| slot.entry.seq);
        self.version += 1;
    }

    pub fn marks(&self) -> &Marks {
        &self.marks
    }

    /// Reads `marks.json` again: the command line may have changed it.
    pub fn reload_marks(&mut self) {
        if !self.dir.as_os_str().is_empty() {
            self.set_marks(marks::load(&self.dir));
        }
    }

    /// The marks as they now are in `marks.json`, from whoever has just written them.
    pub fn set_marks(&mut self, marks: Marks) {
        // The rows depend on what is said about the exchanges (a filter may ask for the
        // bookmarked ones), not on which of them are selected.
        if marks.entries != self.marks.entries {
            self.version += 1;
        }
        self.marks = marks;
    }

    /// The proxy that recorded this session is no longer feeding it.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    pub fn set_stopped(&mut self) {
        if !self.stopped {
            self.stopped = true;
            // A proxy that stops lets everything it holds go on.
            self.held.clear();
            self.holds_version += 1;
            self.version += 1;
        }
    }

    /// Whether the proxy records what begins now, as the index last said.
    pub fn recording(&self) -> bool {
        self.recording
    }
}

/// Whether `line` is read without the JSON parser. For the tests: that way of reading
/// must be the one in use, and must give what the other gives.
#[cfg(test)]
pub fn reads_fast(line: &str) -> bool {
    flat(line).is_some()
}
