//! Repeat and compose: requests the proxy makes itself.
//!
//! A composed request is given whole (method, URL, header lines in order, body) and sent
//! as given; a repeat is the request of a recorded exchange, composed from its record and
//! sent again, once or many times. Both go to the site through the same upstream client
//! as a client's request does ([`crate::upstream::Upstream`]), with an identity chosen for
//! them, and both are recorded like any other exchange: `client` is `compose` or `repeat`
//! where a client's exchange has its address, and a repeat names the exchange it repeats
//! (`repeat_of`). They have no client connection (`conn`) and no client to answer: the
//! response is read to its end into the record, and that is all that happens to it.
//!
//! **Sent as given.** The header lines go out in the order and spelling given, and nothing
//! is added but what the transport cannot do without. Where what was sent is not what was
//! given, the record says so in a note:
//!
//! - hop-by-hop lines (`Connection`, `Transfer-Encoding`, …) are not sent, as for every
//!   request ([`crate::upstream::not_forwarded_note`]); several lines of one name leave
//!   together, spelled like the first;
//! - pseudo-headers (`:method`, …) are recorded as given and never sent as lines: method
//!   and URL are what the request line, or HTTP/2's own pseudo-headers, are made from;
//! - a body without a `content-length` (and without `transfer-encoding`) gets one, after
//!   the lines given, unless HTTP/2 was asked for, which frames bodies itself;
//! - over HTTP/1.1 the upstream client adds a `Host` line when none was given.
//!
//! **Identity.** [`ReplayIdentity::MirrorOf`] rebuilds a client from what its connection's
//! record holds of it (`raw/conn/NNNNNN.json`: the ClientHello's bytes, the HTTP/2
//! opening); a repeat does the same for the connection its exchange came on. The result is
//! rehearsed and labelled as for a client that is connected ([`crate::mirror`]):
//! `mirrored` only when the rehearsal showed the same hello, otherwise the nearest
//! profile, with the reason on the record. A record that is gone or cannot be used leaves
//! the User-Agent to choose a profile by, and the exchange says so.
//!
//! **HTTP/3.** A repeat of an exchange of an HTTP/3 client goes out as that exchange did:
//! over QUIC by the plain client when it went so (`plain-quic`, `--h3-upstream quic`), else
//! over TCP as the stand-in the client's QUIC hello was given (it is never mirrored).
//!
//! **Recording off.** Both are refused while recording is off: their only result is the
//! record.
//!
//! Every request made here passes [`exchange`], and only there is anything sent: there the
//! rules ([`crate::rules`]) are asked about it, as they are about a client's request. A
//! block rule answers it (or ends it), and what a rule changes of it is changed and on the
//! record as changed. The rules are those in force when the request is sent, not when the
//! exchange it repeats was recorded.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::{Value, json};

use crate::connstore::{self, ClientFacts};
use crate::http1::{self, Header};
use crate::listener::{Shared, claim_identity, host_of, take_trailers};
use crate::rules::Where;
use crate::rules::apply::HeldBody;
use crate::rules::body::EDIT_CAP;
use crate::session::{ExchangeMeta, ExchangeWriter, Outcome, RawExchange, Session};
use crate::upstream::{ClientIdentity, HttpVersion, UpstreamError, UpstreamRequest, body_from};

/// How many times one `repeat` command may send its request.
pub const REPEAT_MAX: u32 = 1000;
/// How many of a `repeat` command's requests may be in flight at once.
pub const REPEAT_CONCURRENCY_MAX: u32 = 32;

/// How far a repeat of a repeat is followed back to the exchange a client sent.
const REPEAT_CHAIN: usize = 16;

/// A request to be made by the proxy itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeRequest {
    pub method: String,
    /// Absolute: `http://…` or `https://…`.
    pub url: String,
    /// The lines of the head, in the order and spelling they are to go out in.
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    /// `h2` or `http/1.1`; `None` leaves the choice to the site (HTTP/1.1 without TLS).
    pub proto: Option<String>,
}

/// Which client the site is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayIdentity {
    /// For a repeat: the client of the repeated exchange, rebuilt from its connection's
    /// record. For a composed request that names no exchange: what a request that came on
    /// no client connection goes out as.
    Recorded,
    /// The client of this connection of the session, rebuilt from its record.
    MirrorOf(u64),
    /// A built-in profile by name, e.g. `chrome_149`.
    Profile(String),
    /// No emulation: the upstream library as it is.
    Plain,
}

impl ReplayIdentity {
    /// The `identity` of the control socket's `compose`: `null` (`None`), `mirror:CONN`,
    /// `profile:NAME` or `plain`.
    pub fn parse(text: Option<&str>) -> Result<ReplayIdentity, String> {
        let Some(text) = text else { return Ok(ReplayIdentity::Recorded) };
        let parsed = match text.split_once(':') {
            None if text == "plain" => Some(ReplayIdentity::Plain),
            Some(("mirror", conn)) => conn.parse().ok().map(ReplayIdentity::MirrorOf),
            Some(("profile", name)) if !name.is_empty() => Some(ReplayIdentity::Profile(name.to_string())),
            _ => None,
        };
        parsed.ok_or_else(|| format!("identity {text:?} is not one of mirror:CONN (a connection's number), profile:NAME, plain, or null"))
    }

    /// As [`ReplayIdentity::parse`] reads it; `None` for [`ReplayIdentity::Recorded`].
    pub fn label(&self) -> Option<String> {
        match self {
            ReplayIdentity::Recorded => None,
            ReplayIdentity::MirrorOf(conn) => Some(format!("mirror:{conn}")),
            ReplayIdentity::Profile(name) => Some(format!("profile:{name}")),
            ReplayIdentity::Plain => Some("plain".to_string()),
        }
    }
}

impl ComposeRequest {
    /// The `request` of the control socket's `compose`:
    /// `{"method","url","headers":[["n","v"]],"body_b64":null|"…","proto":null|"h2"|"http/1.1"}`.
    /// A header value that is not text is `{"base64":"…"}`, as in `raw/NNNNNN.json`;
    /// `headers`, `body_b64` and `proto` may be left out.
    pub fn from_json(request: &Value) -> Result<ComposeRequest, String> {
        if !request.is_object() {
            return Err("the request must be an object with \"method\", \"url\", \"headers\", \"body_b64\" and \"proto\"".into());
        }
        let text = |key: &str| request[key].as_str().map(str::to_string).ok_or(format!("the request's \"{key}\" must be a string"));
        let mut headers = Vec::new();
        let malformed = || "the request's \"headers\" must be a list of [name, value] pairs".to_string();
        match &request["headers"] {
            Value::Null => {}
            Value::Array(pairs) => {
                for pair in pairs {
                    let (Some(name), Some(value), Some(2)) = (pair[0].as_str(), pair.get(1), pair.as_array().map(Vec::len)) else { return Err(malformed()) };
                    let value = match (value.as_str(), value["base64"].as_str()) {
                        (Some(text), _) => text.as_bytes().to_vec(),
                        (None, Some(encoded)) => BASE64.decode(encoded).map_err(|e| format!("the request's \"headers\": the base64 value of {name:?} cannot be read ({e})"))?,
                        (None, None) => return Err(malformed()),
                    };
                    headers.push(Header { name: name.to_string(), value });
                }
            }
            _ => return Err(malformed()),
        }
        let body = match &request["body_b64"] {
            Value::Null => Vec::new(),
            Value::String(encoded) => BASE64.decode(encoded).map_err(|e| format!("the request's \"body_b64\" is not base64 ({e})"))?,
            _ => return Err("the request's \"body_b64\" must be a base64 string or null".into()),
        };
        let proto = match &request["proto"] {
            Value::Null => None,
            Value::String(proto) => Some(proto.clone()),
            _ => return Err("the request's \"proto\" must be \"h2\", \"http/1.1\" or null".into()),
        };
        Ok(ComposeRequest { method: text("method")?, url: text("url")?, headers, body, proto })
    }

    /// What [`ComposeRequest::from_json`] reads.
    pub fn to_json(&self) -> Value {
        let headers: Vec<Value> = self
            .headers
            .iter()
            .map(|h| match std::str::from_utf8(&h.value) {
                Ok(text) => json!([h.name, text]),
                Err(_) => json!([h.name, {"base64": BASE64.encode(&h.value)}]),
            })
            .collect();
        json!({
            "method": self.method,
            "url": self.url,
            "headers": headers,
            "body_b64": (!self.body.is_empty()).then(|| BASE64.encode(&self.body)),
            "proto": self.proto,
        })
    }
}

/// The request of a recorded exchange as the client sent it: method, URL, every line of
/// the head in its order and spelling (an HTTP/2 request's pseudo-headers among them, as
/// they are recorded: they are never sent as lines, method and URL say the same), the body
/// (`raw/NNNNNN.req`), and the HTTP version it was spoken in.
pub fn from_record(raw: &RawExchange, body: Vec<u8>) -> ComposeRequest {
    let proto = match raw.proto.as_str() {
        "HTTP/2.0" => Some("h2"),
        // HTTP/1.0 too: the upstream client speaks 1.1, as it did for the client.
        proto if proto.starts_with("HTTP/1.") => Some("http/1.1"),
        _ => None,
    };
    ComposeRequest { method: raw.method.clone(), url: raw.url.clone(), headers: raw.req_headers.clone(), body, proto: proto.map(str::to_string) }
}

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.into())
}

fn not_found(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, why.into())
}

/// Refuses while recording is off or the proxy is stopping: nothing made here could be shown.
fn check_running(shared: &Shared, what: &str) -> io::Result<()> {
    if shared.tasks.is_closed() {
        return Err(io::Error::other(format!("{what}: the proxy is stopping")));
    }
    if !shared.session.recording() {
        return Err(io::Error::other(format!(
            "{what}: recording is off, and the record is the only place its result could be shown. Switch it on first (`record on`)"
        )));
    }
    Ok(())
}

/// Whether `url` is one a request can be made to, and whether it is `https`.
fn checked_url(url: &str) -> Result<bool, String> {
    let refused = || format!("URL {url:?} cannot be requested: an absolute http:// or https:// URL with a host is needed");
    let (scheme, rest) = url.split_once("://").ok_or_else(refused)?;
    let https = scheme.eq_ignore_ascii_case("https");
    if !(https || scheme.eq_ignore_ascii_case("http")) || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(refused());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    match crate::tls::url_target(url, if https { "https" } else { "http" }) {
        Some((host, _)) if !host.is_empty() && !authority.ends_with(':') => Ok(https),
        _ => Err(refused()),
    }
}

/// The path and query of an absolute URL, as a request line or `:path` carries them.
fn path_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let rest = rest.split('#').next().unwrap_or_default();
    match rest.find(['/', '?']) {
        Some(at) if rest[at..].starts_with('/') => rest[at..].to_string(),
        Some(at) => format!("/{}", &rest[at..]),
        None => "/".to_string(),
    }
}

/// The authority of an absolute URL as written, without user information.
fn authority_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.rsplit_once('@').map_or(authority, |(_, host)| host)
}

/// What the record must say about pseudo-headers among the lines given: they are recorded
/// and never sent as lines.
fn pseudo_note(given: &[Header], method: &str, url: &str) -> Option<String> {
    let pseudo: Vec<&Header> = given.iter().filter(|h| h.name.starts_with(':')).collect();
    if pseudo.is_empty() {
        return None;
    }
    let scheme = url.split_once("://").map_or("", |(scheme, _)| scheme);
    let differing: Vec<String> = pseudo
        .iter()
        .filter(|h| {
            let value = String::from_utf8_lossy(&h.value);
            match h.name.as_str() {
                ":method" => value != method,
                ":scheme" => !value.eq_ignore_ascii_case(scheme),
                ":authority" => !value.eq_ignore_ascii_case(authority_of(url)),
                ":path" => value != path_of(url),
                _ => true,
            }
        })
        .map(|h| format!("{}: {}", h.name, String::from_utf8_lossy(&h.value)))
        .collect();
    Some(if differing.is_empty() {
        "the pseudo-headers are recorded as they were given; they were not sent as lines: the method and the URL, which say the same, are what the upstream client makes the request line (HTTP/1.1) or its own pseudo-headers (HTTP/2) from".to_string()
    } else {
        format!(
            "pseudo-headers given were not sent ({}): the method and the URL of the request decide what goes out, and they say otherwise",
            differing.join(", ")
        )
    })
}

/// Whether the upstream client sends a body of this method only when it is told its
/// length: it chunks no GET and no HEAD, and a body without a length is then not sent.
fn never_chunked(method: &str) -> bool {
    method == "GET" || method == "HEAD"
}

/// A request ready to go out, as often as it is asked for.
struct Prepared {
    method: String,
    url: String,
    https: bool,
    /// `None`: the site chooses.
    version: Option<HttpVersion>,
    /// The lines as given: what the record holds.
    given: Vec<Header>,
    /// The lines handed to the upstream client: those given and what had to be added.
    sent: Vec<Header>,
    body: Bytes,
    identity: Arc<ClientIdentity>,
    notes: Vec<String>,
    allow_local: bool,
    /// Over QUIC, by the plain client: as the HTTP/3 exchange it repeats went.
    quic: bool,
}

impl Prepared {
    /// The version the request is expected to go out in, before the site has chosen.
    fn expected(&self) -> HttpVersion {
        if self.quic {
            return HttpVersion::H3;
        }
        self.version.unwrap_or(if self.https && self.identity.for_url(&self.url).offers_h2() { HttpVersion::H2 } else { HttpVersion::H1 })
    }
}

/// Why a connection's record does not yield a client.
enum NoFacts {
    Missing(String),
    Unusable(String),
}

/// The client of connection `conn` of this session, from its record on disk.
async fn conn_facts(shared: &Shared, conn: u64) -> Result<(ClientFacts, Option<u32>), NoFacts> {
    let path = shared.session.dir().join(format!("{}/{conn:06}.json", connstore::CONN_DIR));
    let text = tokio::fs::read_to_string(&path).await.map_err(|e| NoFacts::Missing(e.to_string()))?;
    let record: Value = serde_json::from_str(&text).map_err(|e| NoFacts::Unusable(format!("it is not JSON ({e})")))?;
    connstore::facts_from_record(&record).map_err(NoFacts::Unusable)
}

/// The record of exchange `seq` of this session.
fn raw_of(shared: &Shared, seq: u64) -> io::Result<RawExchange> {
    Session::open(shared.session.dir())?.raw(seq).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => not_found(format!(
            "no exchange {seq} in this session: a repeat is of an exchange the running proxy has recorded (a tunnel has no request to repeat; for a request out of an older session, compose it)"
        )),
        _ => io::Error::new(e.kind(), format!("the record of exchange {seq} cannot be read: {e}")),
    })
}

/// The note for an identity that was rebuilt from connection `conn`'s ClientHello.
fn rebuilt_note(identity: &ClientIdentity, conn: u64) -> String {
    match identity.kind() {
        "mirrored" => format!(
            "identity: rebuilt from the ClientHello of connection {conn} on record; a rehearsal on loopback showed the upstream client to send that hello"
        ),
        _ => format!("identity: rebuilt from the ClientHello of connection {conn} on record, but not its mirror: the site was shown {} ({})", identity.label(), identity.why()),
    }
}

/// The identity a repeat of `raw` goes out with: the client of the exchange a client sent
/// (through however many repeats), rebuilt from its connection's record; or what stands in.
async fn recorded_identity(shared: &Shared, raw: &RawExchange, user_agent: Option<&str>, host: &str) -> (Arc<ClientIdentity>, Vec<String>) {
    let upstream = &shared.upstream;
    if !upstream.mirrors() {
        return (upstream.fixed(), vec![format!("identity: this proxy shows every site {}; so does this request", upstream.label())]);
    }
    // A repeat of a repeat is a repeat of what a client once sent.
    let mut source = raw.clone();
    for _ in 0..REPEAT_CHAIN {
        match source.repeat_of.filter(|_| source.conn.is_none()).map(|seq| raw_of(shared, seq)) {
            Some(Ok(earlier)) => source = earlier,
            _ => break,
        }
    }
    let stand_in = |why: String| {
        let identity = upstream.identity_by_user_agent(user_agent, why);
        let note = format!("identity: the site was shown {}, not the mirror of the recorded client: {}", identity.label(), identity.why());
        (identity, vec![note])
    };
    let Some(conn) = source.conn else {
        // Made by the proxy itself: its record says what it went out as, not from what.
        let named = source.identity.as_deref().and_then(|label| label.strip_prefix("profile:").or_else(|| label.strip_prefix("nearest:")));
        return match (source.identity.as_deref(), named.map(|name| upstream.identity_named(Some(name), "the exchange this was made from went out as it"))) {
            (Some("plain"), _) => match upstream.identity_named(None, "the exchange this was made from went out without emulation") {
                Ok(identity) => (identity, vec![format!("identity: plain, as exchange {} went out", source.seq)]),
                Err(_) => stand_in(format!("exchange {} names no client connection", source.seq)),
            },
            (_, Some(Ok(identity))) => {
                let note = format!("identity: {}, the profile exchange {} went out as", identity.label(), source.seq);
                (identity, vec![note])
            }
            _ => stand_in(format!("exchange {} came on no client connection (the proxy made it itself) and its record does not say whose hello it was sent with", source.seq)),
        };
    };
    match conn_facts(shared, conn).await {
        Ok((facts, first_stream)) => {
            let identity = upstream.mirror_of(&facts, first_stream, user_agent, host).await;
            let note = rebuilt_note(&identity, conn);
            (identity, vec![note])
        }
        Err(NoFacts::Missing(why)) => stand_in(format!("the record of connection {conn}, which exchange {} came on, is not there any more ({why})", source.seq)),
        Err(NoFacts::Unusable(why)) => stand_in(format!("the record of connection {conn}, which exchange {} came on, does not yield its client: {why}", source.seq)),
    }
}

/// The identity a request goes out with, and what its record says about that.
async fn resolve_identity(
    shared: &Shared,
    asked: &ReplayIdentity,
    source: Option<&RawExchange>,
    https: bool,
    user_agent: Option<&str>,
    host: &str,
) -> io::Result<(Arc<ClientIdentity>, Vec<String>)> {
    let upstream = &shared.upstream;
    // What is asked for is looked at before anything else: a profile nobody knows or a
    // connection that is not there is an error, whatever the URL.
    let (identity, notes) = match asked {
        ReplayIdentity::Profile(name) => {
            let identity = upstream.identity_named(Some(name), "the request asked for this profile").map_err(|e| invalid(e.to_string()))?;
            (identity, Vec::new())
        }
        ReplayIdentity::Plain => (upstream.identity_named(None, "the request asked for no emulation").map_err(|e| invalid(e.to_string()))?, Vec::new()),
        ReplayIdentity::MirrorOf(conn) => {
            let (facts, first_stream) = conn_facts(shared, *conn).await.map_err(|e| match e {
                NoFacts::Missing(why) => not_found(format!("no connection {conn} on record in this session ({why}); `show --conns` lists the ones there are")),
                NoFacts::Unusable(why) => invalid(format!("connection {conn} cannot be mirrored: {why}")),
            })?;
            if !https {
                (upstream.fixed(), Vec::new())
            } else {
                let identity = upstream.mirror_of(&facts, first_stream, user_agent, host).await;
                let note = rebuilt_note(&identity, *conn);
                (identity, vec![note])
            }
        }
        ReplayIdentity::Recorded => match source {
            Some(raw) if https => recorded_identity(shared, raw, user_agent, host).await,
            Some(_) => (upstream.fixed(), Vec::new()),
            None => {
                let identity = upstream.fixed();
                let note = format!(
                    "identity: none was asked for and the request names no recorded exchange to take one from: the site was shown {}, as for a request that came on no client connection",
                    identity.label()
                );
                (identity, vec![note])
            }
        },
    };
    if !https {
        // Without TLS no ClientHello is sent: there is nothing an identity could show in.
        let note = asked.label().filter(|_| *asked != ReplayIdentity::Plain).map(|label| format!("identity {label} was asked for and shows in nothing: an http:// request sends no ClientHello"));
        return Ok((identity, note.into_iter().collect()));
    }
    Ok((identity, notes))
}

/// Checks a request and decides everything about it that does not change from one sending
/// to the next. `source` is the recorded exchange [`ReplayIdentity::Recorded`] refers to.
async fn prepare(shared: &Shared, req: ComposeRequest, asked: &ReplayIdentity, source: Option<&RawExchange>) -> io::Result<Prepared> {
    let ComposeRequest { method, url, headers: given, body, proto } = req;
    let https = checked_url(&url).map_err(invalid)?;
    // A token (RFC 9110): what a request line can carry.
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if method.is_empty() || !method.bytes().all(token) {
        return Err(invalid(format!("method {method:?} is not an HTTP method: a word such as GET or POST is needed")));
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        return Err(invalid("method CONNECT asks for a tunnel, which is not a request that can be composed"));
    }
    let version = match proto.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None => (!https).then_some(HttpVersion::H1),
        Some("h2" | "http/2" | "http/2.0") if https => Some(HttpVersion::H2),
        Some("h2" | "http/2" | "http/2.0") => return Err(invalid(format!("proto h2 needs an https:// URL: the upstream client speaks HTTP/2 over TLS only, and {url:?} is not one"))),
        Some("http/1.1" | "http/1.0") => Some(HttpVersion::H1),
        Some(_) => return Err(invalid(format!("proto {:?} is not known: say \"h2\", \"http/1.1\", or null to let the site choose", proto.unwrap_or_default()))),
    };
    for h in given.iter().filter(|h| !h.name.starts_with(':')) {
        if http::HeaderName::from_bytes(h.name.as_bytes()).is_err() {
            return Err(invalid(format!("header name {:?} cannot be sent: a name is letters, digits and - _ . ~ ! # $ % & ' * + ^ ` |", h.name)));
        }
        if http::HeaderValue::from_bytes(&h.value).is_err() {
            return Err(invalid(format!("the value of header {:?} cannot be sent: it holds a line break or another control character", h.name)));
        }
    }

    let mut notes = Vec::new();
    let mut sent = given.clone();
    let stated = http1::header(&given, "content-length").map(|value| String::from_utf8_lossy(value).trim().to_string());
    match stated {
        Some(stated) if stated.parse::<usize>().ok() != Some(body.len()) => {
            return Err(invalid(format!(
                "content-length says {stated} and the body has {} bytes: the upstream client cannot send a body that is not as long as its head says. \
                 Set the header to {}, or leave it out",
                body.len(),
                body.len()
            )));
        }
        Some(_) => {}
        // HTTP/2 frames a body itself; everything else needs to be told where it ends. A
        // request that says `transfer-encoding` is left to the upstream client to chunk, as
        // a client's own is — but for GET and HEAD, whose body it sends only by its length.
        None if !body.is_empty() && version != Some(HttpVersion::H2) && (http1::header(&given, "transfer-encoding").is_none() || never_chunked(&method)) => {
            sent.push(Header::new("content-length", body.len().to_string().as_bytes()));
            notes.push(format!(
                "content-length: {} was added after the lines given: the body needs a length, and none was given (without one the upstream client \
                 sends a body chunked, under a transfer-encoding line of its own, and the body of a GET or HEAD not at all)",
                body.len()
            ));
        }
        None => {}
    }
    notes.extend(pseudo_note(&given, &method, &url));

    let user_agent = http1::header(&given, "user-agent").map(|value| String::from_utf8_lossy(value).into_owned());
    // A repeat of an HTTP/3 exchange that went to its site over QUIC goes so again.
    let over_quic = https.then_some(source).flatten().filter(|_| *asked == ReplayIdentity::Recorded).filter(|raw| raw.proto == "HTTP/3" && raw.identity.as_deref() == Some("plain-quic"));
    let (identity, identity_notes) = match over_quic {
        Some(raw) => {
            let identity = shared.upstream.plain_quic();
            (identity, vec![format!("identity: plain-quic: exchange {} went to its site over QUIC, by the plain client, and so does this request", raw.seq)])
        }
        None => resolve_identity(shared, asked, source, https, user_agent.as_deref(), &host_of(&url)).await?,
    };
    let quic = over_quic.is_some();
    notes.extend(identity_notes);
    // The control socket is this machine's own (mode 0600): whoever asks is on this machine.
    let allow_local = crate::tls::local_targets_allowed(shared.local_targets, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    Ok(Prepared { method, url, https, version, given, sent, body: Bytes::from(body), identity, notes, allow_local, quic })
}

/// Begins the record of one sending of `prepared` and sets it going. Returns its number.
fn begin(shared: &Arc<Shared>, prepared: &Arc<Prepared>, client: &str, repeat_of: Option<u64>, place: Option<tokio::sync::OwnedSemaphorePermit>) -> io::Result<u64> {
    let what = if repeat_of.is_some() { "repeat" } else { "compose" };
    check_running(shared, what)?;
    let expected = prepared.expected();
    let meta = ExchangeMeta {
        client: client.to_string(),
        host: host_of(&prepared.url),
        method: prepared.method.clone(),
        url: prepared.url.clone(),
        proto: expected.as_str().to_string(),
        upstream: shared.upstream.label().to_string(),
        req_headers: prepared.given.clone(),
        req_headers_normalised: false,
        // The bytes of the head are the upstream client's to write: none exist here.
        req_head_raw: None,
        conn: None,
        stream: None,
    };
    let mut record = shared.session.begin_repeat(meta, repeat_of)?;
    if !record.recorded() {
        // Switched off between the check and here.
        check_running(shared, what)?;
        return Err(io::Error::other(format!("{what}: recording is off")));
    }
    let seq = record.seq();
    record.note(&match repeat_of {
        Some(of) => format!("sent by the proxy itself: a repeat of exchange {of}"),
        None => "sent by the proxy itself: a composed request".to_string(),
    });
    claim_identity(&mut record, Some(&prepared.identity), &prepared.url);
    for note in &prepared.notes {
        record.note(note);
    }
    if let Some(note) = crate::upstream::not_forwarded_note(&prepared.sent, expected) {
        record.note(&note);
    }
    let (shared_too, prepared) = (shared.clone(), prepared.clone());
    // Among the proxy's tasks: a stop ends it, and its record is then written incomplete.
    shared.tasks.spawn(async move {
        let _place = place;
        exchange(&shared_too, &prepared, record).await;
    });
    Ok(seq)
}

/// One request the proxy makes itself and its response, into `record`. Every request made
/// by repeat and compose passes here, and nowhere else is one sent.
async fn exchange(shared: &Shared, prepared: &Prepared, mut record: ExchangeWriter) {
    let expected = prepared.expected();
    // The rules, on what is about to go out: the same two questions a client's request is
    // asked ([`crate::rules::apply`]). There is no client to answer or to hang up on: an
    // answer of a rule's is the exchange's response, a drop its end.
    let mut ruled = match crate::rules::apply::request(shared, &mut record, &prepared.method, &prepared.url, &prepared.sent) {
        crate::rules::apply::Request::Untouched => None,
        crate::rules::apply::Request::Forward(ruled) => Some(ruled),
        crate::rules::apply::Request::Answer(mut canned) => {
            let _ = record.request_body(&prepared.body);
            let read = crate::rules::apply::record_canned(&mut record, &mut canned, prepared.method.eq_ignore_ascii_case("HEAD")).await;
            let _ = record.finish(read.map_or_else(Outcome::Failed, |()| Outcome::Complete));
            return;
        }
        crate::rules::apply::Request::Drop(why) => {
            let _ = record.request_body(&prepared.body);
            let _ = record.finish(Outcome::Failed(why));
            return;
        }
    };
    // The body is all here: a body step of a rule changes it now, before anything leaves.
    let mut body = prepared.body.clone();
    if !body.is_empty()
        && let Some(ruled) = ruled.as_deref_mut().filter(|ruled| ruled.wants_request_body())
    {
        if body.len() > EDIT_CAP {
            crate::rules::apply::body_too_large(ruled, &mut record, Where::Request);
        } else if let Some(changed) = crate::rules::apply::request_body(ruled, &mut record, &body) {
            body = Bytes::from(changed);
        }
    }
    // A breakpoint holds what the proxy sends itself like a client's request. Nobody
    // waits for its answer: there is no client to watch.
    if let Some(ruled) = ruled.as_deref_mut() {
        let too_large = body.len() > EDIT_CAP;
        let mut whole = (!too_large && !body.is_empty()).then(|| body.to_vec());
        let held_body = match &whole {
            Some(whole) => HeldBody::Whole(whole),
            None if too_large => HeldBody::TooLarge,
            None => HeldBody::None,
        };
        if let Some(holding) = crate::rules::apply::hold_request(ruled, &mut record, held_body) {
            let decision = shared.holds.hold_as(holding).await;
            if let Err(ended) = crate::rules::apply::request_released(shared, ruled, &mut record, Some(decision), &mut whole, too_large) {
                let _ = record.request_body(&prepared.body);
                let _ = record.finish(ended.outcome());
                return;
            }
            if !too_large {
                body = Bytes::from(whole.unwrap_or_default());
            }
        }
    }
    let (method, url, headers) = match &ruled {
        Some(ruled) => (ruled.out.method.clone(), ruled.out.url.clone(), ruled.out.headers.clone()),
        None => (prepared.method.clone(), prepared.url.clone(), prepared.sent.clone()),
    };
    // A rule that sent the request elsewhere (Map Remote): what the site is shown is
    // judged by where it really goes, and without TLS there is no HTTP/2 to speak.
    let mut version = expected;
    if url != prepared.url {
        claim_identity(&mut record, Some(&prepared.identity), &url);
        if version == HttpVersion::H2 && !url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:")) {
            version = HttpVersion::H1;
            record.note("the rules sent this request to an http:// URL: without TLS the site was asked in HTTP/1.1, which is all the upstream client speaks there");
        }
    }
    crate::listener::note_spoof(shared, &mut record, &url, None);
    let request = UpstreamRequest {
        method,
        url,
        version,
        headers,
        body: (!body.is_empty()).then(|| body_from(body)),
        allow_local: prepared.allow_local,
        connect_to: None,
        identity: Some(prepared.identity.clone()),
    };
    record.upstream_called();
    let _ = record.request_body(&prepared.body);
    // The body is all there when the call is made: there is no later moment to tell.
    record.request_sent();
    let over_quic = prepared.quic && request.url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:"));
    let answer = match prepared.version {
        _ if over_quic => shared.upstream.send_quic(request).await,
        Some(_) => shared.upstream.send(request).await,
        None => shared.upstream.send_any_version(request).await,
    };
    let res = match answer {
        Ok(res) => res,
        Err(e) => {
            if prepared.version.is_none() {
                record.note(&format!("no HTTP version was asked for and no answer came: {} is what was expected, not what was spoken", expected.as_str()));
            }
            let error = match e {
                UpstreamError::LocalTarget(why) => {
                    record.note("the request was not sent anywhere: the proxy takes nobody to this machine's own services as it is set up");
                    why
                }
                other => other.to_string(),
            };
            let _ = record.finish(Outcome::Failed(error));
            return;
        }
    };
    if prepared.version.is_none() {
        record.proto(res.version.as_str());
    }
    if res.version == HttpVersion::H1 {
        if http1::header(&prepared.sent, "host").is_none() {
            record.note(&format!(
                "no Host header was given: the upstream client added its own (`host: {}`, after the other lines), which HTTP/1.1 cannot do without",
                authority_of(&prepared.url)
            ));
        }
        if !prepared.body.is_empty() && http1::header(&prepared.sent, "content-length").is_none() {
            record.note("the body went out chunked, under the upstream client's own `transfer-encoding: chunked` line (lower case, after the lines given)");
        }
    }
    if let Some(addr) = res.remote_addr.filter(|_| shared.upstream_proxy.is_none()) {
        record.remote_addr(addr);
    }
    // Nobody is delivered this response: what the rules make of its head is on the record
    // all the same (`delivered`), as it is for a client's.
    let without_body = prepared.method.eq_ignore_ascii_case("HEAD") || (100..200).contains(&res.status) || res.status == 204 || res.status == 304;
    let mut answer = crate::rules::apply::response(ruled.as_deref(), &mut record, res.status, &res.headers, without_body);
    for why in res.reordered.iter().chain(&res.notes) {
        record.note(why);
    }
    let mut body = res.body;
    let mut received: u64 = 0;
    // The body as it comes, kept while a rule wants it whole and it is not too large.
    let mut kept = answer.wants_body().then(Vec::new);
    let outcome = loop {
        match body.next().await {
            Some(Ok(piece)) => {
                received += piece.len() as u64;
                let _ = record.response_body(&piece);
                match &mut kept {
                    Some(all) if all.len() + piece.len() <= EDIT_CAP => all.extend_from_slice(&piece),
                    Some(_) => {
                        kept = None;
                        if let Some(ruled) = ruled.as_deref() {
                            crate::rules::apply::body_too_large(ruled, &mut record, Where::Response);
                        }
                    }
                    None => {}
                }
            }
            Some(Err(e)) => break Outcome::Failed(format!("the response body broke off after {received} bytes: {e}")),
            None => {
                record.response_done();
                record.response_trailers(take_trailers(&res.trailers));
                // What a client would have been delivered, for the record: what the body
                // steps make of it, and what a breakpoint that holds it is told to.
                let Some(ruled) = ruled.as_deref() else { break Outcome::Complete };
                let h2 = res.version == HttpVersion::H2;
                let too_large = answer.wants_body() && kept.is_none();
                let mut whole = kept.take().map(|all| crate::rules::apply::response_body(ruled, &mut record, &mut answer, &all, h2).unwrap_or(all));
                let held_body = match &whole {
                    Some(whole) => HeldBody::Whole(whole),
                    None if too_large => HeldBody::TooLarge,
                    None => HeldBody::None,
                };
                if let Some(holding) = crate::rules::apply::hold_response(ruled, &mut record, &mut answer, held_body) {
                    let decision = shared.holds.hold_as(holding).await;
                    if let Err(ended) = crate::rules::apply::response_released(shared, &mut record, &mut answer, Some(decision), &mut whole, too_large, h2) {
                        break ended.outcome();
                    }
                }
                break Outcome::Complete;
            }
        }
    };
    let _ = record.finish(outcome);
}

/// Sends `req` once, as `identity`, and records it as an exchange whose `client` is
/// `client` (`compose`, or `repeat` with the exchange repeated in `repeat_of`). Returns the
/// new exchange's number once it has begun: the request is on its way, the answer is not
/// waited for. With [`ReplayIdentity::Recorded`], `repeat_of` is also the exchange whose
/// client the request goes out as.
pub(crate) async fn compose(shared: &Arc<Shared>, req: ComposeRequest, identity: ReplayIdentity, client: &str, repeat_of: Option<u64>) -> io::Result<u64> {
    compose_from(shared, req, identity, client, repeat_of, repeat_of).await
}

/// [`compose`], with the exchange a [`ReplayIdentity::Recorded`] request takes its
/// identity from named apart from `repeat_of`: a request made from a recorded one and then
/// changed is no repeat of it, and can still go out as its client.
pub(crate) async fn compose_from(
    shared: &Arc<Shared>,
    req: ComposeRequest,
    identity: ReplayIdentity,
    client: &str,
    repeat_of: Option<u64>,
    from: Option<u64>,
) -> io::Result<u64> {
    check_running(shared, if repeat_of.is_some() { "repeat" } else { "compose" })?;
    let source = match from.filter(|_| identity == ReplayIdentity::Recorded) {
        Some(seq) => Some(raw_of(shared, seq)?),
        None => None,
    };
    let prepared = Arc::new(prepare(shared, req, &identity, source.as_ref()).await?);
    begin(shared, &prepared, client, repeat_of, None)
}

/// Sends the request of exchange `seq` of this session again, `count` times, at most
/// `concurrency` of them in flight at once and `delay` between one start and the next,
/// each as the client that sent it ([`ReplayIdentity::Recorded`]). Returns the numbers of
/// the new exchanges, in the order they began, once the last has begun.
pub(crate) async fn repeat(shared: &Arc<Shared>, seq: u64, count: u32, concurrency: u32, delay: Duration) -> io::Result<Vec<u64>> {
    if count < 1 || concurrency < 1 {
        return Err(invalid("repeat: count and concurrency must each be at least 1"));
    }
    if count > REPEAT_MAX {
        return Err(invalid(format!("repeat: {count} times is over the limit of {REPEAT_MAX} for one command; nothing was sent")));
    }
    if concurrency > REPEAT_CONCURRENCY_MAX {
        return Err(invalid(format!("repeat: a concurrency of {concurrency} is over the limit of {REPEAT_CONCURRENCY_MAX}; nothing was sent")));
    }
    check_running(shared, "repeat")?;
    let raw = raw_of(shared, seq)?;
    let body = match tokio::fs::read(Session::open(shared.session.dir())?.request_body_path(seq)).await {
        Ok(body) => body,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(io::Error::new(e.kind(), format!("the request body of exchange {seq} cannot be read: {e}"))),
    };
    let prepared = prepare(shared, from_record(&raw, body), &ReplayIdentity::Recorded, Some(&raw))
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("exchange {seq} cannot be repeated: {e}")))?;
    let prepared = Arc::new(prepared);
    let places = Arc::new(tokio::sync::Semaphore::new(concurrency as usize));
    let mut seqs = Vec::with_capacity(count as usize);
    for nth in 0..count {
        if nth > 0 && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let Ok(place) = places.clone().acquire_owned().await else { break };
        match begin(shared, &prepared, "repeat", Some(seq), Some(place)) {
            Ok(new) => seqs.push(new),
            Err(e) if seqs.is_empty() => return Err(e),
            Err(e) => return Err(io::Error::other(format!("{e}; {} of {count} had begun before that: {seqs:?}", seqs.len()))),
        }
    }
    Ok(seqs)
}

fn failed(error: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": error.to_string()})
}

/// A whole number among a control command's fields; `default` when it is not there.
fn number(asked: &Value, command: &str, key: &str, default: Option<u64>) -> Result<u64, String> {
    match (&asked[key], default) {
        (Value::Null, Some(default)) => Ok(default),
        (value, _) => value.as_u64().ok_or(format!("{command}: \"{key}\" must be a whole number, not {value}")),
    }
}

/// `{"cmd":"repeat","seq":12,"count":1,"concurrency":1,"delay_ms":0}` →
/// `{"ok":true,"seqs":[…]}`, once every one of them has begun.
pub(crate) async fn control_repeat(shared: &Arc<Shared>, asked: &Value) -> Value {
    let args = (|| {
        let small = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        Ok::<_, String>((
            number(asked, "repeat", "seq", None)?,
            small(number(asked, "repeat", "count", Some(1))?),
            small(number(asked, "repeat", "concurrency", Some(1))?),
            Duration::from_millis(number(asked, "repeat", "delay_ms", Some(0))?),
        ))
    })();
    let (seq, count, concurrency, delay) = match args {
        Ok(args) => args,
        Err(why) => return failed(why),
    };
    match repeat(shared, seq, count, concurrency, delay).await {
        Ok(seqs) => json!({"ok": true, "seqs": seqs}),
        Err(e) => failed(e),
    }
}

/// `{"cmd":"compose","request":{…},"identity":null|"mirror:CONN"|"profile:NAME"|"plain"}`
/// → `{"ok":true,"seq":N}`, once the exchange has begun. With `"from":SEQ` beside a null
/// identity the request goes out as the client of that recorded exchange, as a repeat of
/// it would.
pub(crate) async fn control_compose(shared: &Arc<Shared>, asked: &Value) -> Value {
    if !asked["request"].is_object() {
        return failed("compose: \"request\" must be an object with \"method\", \"url\", \"headers\", \"body_b64\" and \"proto\"");
    }
    let request = match ComposeRequest::from_json(&asked["request"]) {
        Ok(request) => request,
        Err(why) => return failed(format!("compose: {why}")),
    };
    let identity = match &asked["identity"] {
        Value::Null => Ok(ReplayIdentity::Recorded),
        Value::String(text) => ReplayIdentity::parse(Some(text)),
        other => Err(format!("identity {other} is not one of mirror:CONN (a connection's number), profile:NAME, plain, or null")),
    };
    let from = match &asked["from"] {
        Value::Null => Ok(None),
        _ => number(asked, "compose", "from", None).map(Some),
    };
    let (identity, from) = match (identity, from) {
        (Ok(identity), Ok(from)) => (identity, from),
        (Err(why), _) => return failed(format!("compose: {why}")),
        (_, Err(why)) => return failed(why),
    };
    match compose_from(shared, request, identity, "compose", None, from).await {
        Ok(seq) => json!({"ok": true, "seq": seq}),
        Err(e) => failed(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_judged_before_anything_is_begun() {
        for (url, https) in [("http://a.test", false), ("HTTP://a.test:8080/x?y#z", false), ("https://user:pw@a.test/", true), ("https://[::1]:8443/p", true), ("http://127.0.0.1/", false)] {
            assert_eq!(checked_url(url), Ok(https), "{url}");
        }
        for url in ["", "a.test/x", "/x", "ftp://a.test/", "http://", "http:///x", "http://?q", "https://a b/", "http://a.test/\r\nX: 1", "http://a.test:/", "ws://a.test/"] {
            assert!(checked_url(url).is_err(), "{url:?} passed");
        }
    }

    #[test]
    fn a_url_is_taken_apart_as_a_request_carries_it() {
        for (url, authority, path) in [
            ("https://a.test/p?q=1#frag", "a.test", "/p?q=1"),
            ("http://u:p@a.test:81", "a.test:81", "/"),
            ("http://a.test?q", "a.test", "/?q"),
            ("https://[::1]:8443/x/y", "[::1]:8443", "/x/y"),
        ] {
            assert_eq!((authority_of(url), path_of(url).as_str()), (authority, path), "{url}");
        }
    }

    #[test]
    fn pseudo_headers_given_are_explained() {
        let h = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect::<Vec<_>>();
        assert_eq!(pseudo_note(&h(&[("accept", "*/*")]), "GET", "https://a.test/"), None);
        let same = pseudo_note(&h(&[(":method", "GET"), (":authority", "A.test"), (":scheme", "https"), (":path", "/x?y")]), "GET", "https://a.test/x?y").unwrap();
        assert!(same.contains("say the same"), "{same}");
        let other = pseudo_note(&h(&[(":method", "POST"), (":path", "/old"), (":protocol", "websocket")]), "GET", "https://a.test/new").unwrap();
        assert!(other.contains(":method: POST") && other.contains(":path: /old") && other.contains(":protocol: websocket") && other.contains("otherwise"), "{other}");
    }
}
