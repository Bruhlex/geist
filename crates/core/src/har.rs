//! HAR 1.2 out of a session, and a session out of a HAR.
//!
//! **Export** ([`export`]) writes the exchanges of a session (all of them, or those asked
//! for by number; a tunnel is no exchange and has no place in a HAR) as HAR 1.2 is written
//! by browsers — Chrome DevTools' "Save all as HAR with content" is the model, key order and
//! all:
//!
//! - `log`: `version` `1.2`, `creator` `{"name":"Geist","version":…}`, `pages` (none), and
//!   one entry per exchange, in the order of their numbers.
//! - An entry: `cache` `{}`; `connection` (the number of the client connection the request
//!   came on, as a string); `request`; `response`; `serverIPAddress` (where the request went,
//!   without its port); `startedDateTime` (UTC, milliseconds); `time` (the sum of the
//!   timings that are known); `timings`.
//! - `request`: `method`, `url` (without a fragment), `httpVersion` (`http/1.1`, `http/2.0`,
//!   `h3`), `headers` in the order and spelling recorded (an HTTP/2 request's
//!   pseudo-headers first, as Chrome has them), `queryString` and `cookies` taken apart,
//!   `headersSize` (the bytes of an HTTP/1 head, which are on record; -1 otherwise),
//!   `bodySize`, and `postData` (`mimeType`, `text`, and `params` for a form) when there is
//!   a body. HAR has no `encoding` for a request body: one that is not text is base64 in
//!   `text`, and `"_encoding": "base64"` says so.
//! - `response`: `status`, `statusText` (the standard phrase over HTTP/1, none over HTTP/2
//!   and HTTP/3, as browsers write it), `httpVersion`, `headers` as recorded, `cookies` from
//!   `Set-Cookie`, `content` — `size` and `mimeType`, the body with its content coding
//!   undone (`compression` saying how much it shrank), as text, or base64 with `"encoding":
//!   "base64"` when it is not text — `redirectURL`, `headersSize` (-1: the response head's
//!   bytes are not on record), `bodySize` (the body's bytes as they came), `_error`.
//! - `timings`: `blocked`, `send`, `wait`, `receive` from the record; `dns`, `connect` and
//!   `ssl` are -1 (the upstream client does not say how long those took; they are inside
//!   `send` and `wait` when a connection had to be made). `send`, `wait` and `receive` that
//!   the exchange did not reach are 0, which HAR requires of them.
//! - `_geist`, what only the proxy knows: the exchange's number, client, connection
//!   (what its record says of it: the client, the process, how it came, its fingerprints,
//!   the identity the site was shown), identity, rules, notes, outcome, marks, trailers, the
//!   heads as they left or were delivered where rules changed them, and the response body as
//!   it came over the wire (`body_as_received`) when `content` has it decoded.
//! - `_webSocketMessages` for a WebSocket, as Chrome writes them.
//!
//! A body larger than [`EXPORT_BODY_CAP`] is not put in the file; the entry says so.
//!
//! **Import** ([`import`]) makes a new session directory out of a HAR file: one exchange
//! per entry, its `client` `imported`, a note saying where it came from, the times and
//! timings the file gives, no connection records (a HAR has none). A HAR written by this
//! program comes back as it was — headers in order, bodies byte for byte (`body_as_received`
//! over the decoded `content`), marks, rules, notes. One written by a browser comes in as
//! the browser saved it: its bodies decoded, which the record then says where the headers
//! name a content coding.
//!
//! It is bounded ([`ImportLimits`]): a file larger than `max_file` is not read, one with
//! more than `max_entries` entries is refused, a body larger than `max_body` is left out
//! (and said to be). Nothing in the file is taken for a path: the exchanges are written
//! into the new directory by the session's own writer, under their new numbers, and the
//! directory must be new (or empty).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use crate::http1::Header;
use crate::session::{ExchangeMeta, Outcome, RawExchange, Session, SessionReader, Timings};

/// The largest body that is written into a HAR file.
pub const EXPORT_BODY_CAP: u64 = 64 << 20;

/// What a session made from a HAR has beside its exchanges: where it came from.
pub const IMPORTED_FILE: &str = "imported.json";

/// How much of a HAR file is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    /// A larger file is not read.
    pub max_file: u64,
    /// A larger body (request or response) is left out of the session.
    pub max_body: u64,
    /// A file with more entries is refused.
    pub max_entries: usize,
}

impl Default for ImportLimits {
    fn default() -> Self {
        ImportLimits { max_file: 512 << 20, max_body: 64 << 20, max_entries: 200_000 }
    }
}

/// What came of an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    pub dir: PathBuf,
    /// How many exchanges the session has.
    pub entries: usize,
    /// The entries that could not be taken, each with why.
    pub skipped: Vec<String>,
}

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.into())
}

// ── Export ──────────────────────────────────────────────────────────────────────────────────

/// A body on disk as an export takes it.
enum Body {
    Here(Vec<u8>),
    /// Larger than [`EXPORT_BODY_CAP`]: its size, not its bytes.
    TooLarge(u64),
}

impl Body {
    fn read(path: &Path) -> io::Result<Body> {
        let file = match crate::files::open_regular(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Body::Here(Vec::new())),
            Err(e) => return Err(e),
        };
        let size = file.metadata()?.len();
        if size > EXPORT_BODY_CAP {
            return Ok(Body::TooLarge(size));
        }
        let mut bytes = Vec::with_capacity(size as usize);
        file.take(EXPORT_BODY_CAP).read_to_end(&mut bytes)?;
        Ok(Body::Here(bytes))
    }
}

/// `HTTP/1.1` as a HAR says it.
fn har_version(proto: &str) -> &'static str {
    match proto {
        "HTTP/1.0" => "http/1.0",
        "HTTP/2.0" | "HTTP/2" => "http/2.0",
        "HTTP/3" => "h3",
        _ => "http/1.1",
    }
}

/// A HAR's `httpVersion` as a record says it; `None` for what it does not name.
fn record_version(said: &str) -> Option<&'static str> {
    match said.trim().to_ascii_lowercase().as_str() {
        "http/1.0" => Some("HTTP/1.0"),
        "http/1.1" | "http/1" => Some("HTTP/1.1"),
        "http/2.0" | "http/2" | "h2" | "h2c" => Some("HTTP/2.0"),
        "h3" | "http/3" | "http/3.0" | "h3-29" => Some("HTTP/3"),
        _ => None,
    }
}

/// A time as a HAR has it: UTC, to the millisecond, `Z`.
fn har_time(t: OffsetDateTime) -> String {
    crate::render::index_time(t.to_offset(time::UtcOffset::UTC))
}

fn parse_time(text: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok()
}

/// `%XX` undone; with `plus`, `+` is a space (a form's encoding).
fn percent_decoded(text: &str, plus: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
        match (bytes[at], bytes.get(at + 1).copied().and_then(hex), bytes.get(at + 2).copied().and_then(hex)) {
            (b'%', Some(high), Some(low)) => {
                out.push(high * 16 + low);
                at += 3;
            }
            (b'+', ..) if plus => {
                out.push(b' ');
                at += 1;
            }
            (byte, ..) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `a=1&b=2` as name/value pairs, decoded.
fn pairs_of(text: &str, plus: bool) -> Vec<Value> {
    text.split('&')
        .filter(|piece| !piece.is_empty())
        .map(|piece| {
            let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
            json!({"name": percent_decoded(name, plus), "value": percent_decoded(value, plus)})
        })
        .collect()
}

fn text_of(value: &[u8]) -> String {
    String::from_utf8_lossy(value).into_owned()
}

fn header_list(headers: &[Header]) -> Value {
    Value::Array(headers.iter().map(|h| json!({"name": h.name, "value": text_of(&h.value)})).collect())
}

/// The first value of a header, as text.
fn header_text(headers: &[Header], name: &str) -> Option<String> {
    crate::http1::header(headers, name).map(text_of)
}

/// The cookies a request sent, from its `Cookie` lines.
fn request_cookies(headers: &[Header]) -> Value {
    let mut cookies = Vec::new();
    for line in headers.iter().filter(|h| h.name.eq_ignore_ascii_case("cookie")) {
        for piece in text_of(&line.value).split(';').map(str::trim).filter(|piece| !piece.is_empty()) {
            let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
            cookies.push(json!({"name": name.trim(), "value": value.trim()}));
        }
    }
    Value::Array(cookies)
}

/// The cookies a response set, from its `Set-Cookie` lines: what each says of itself.
fn response_cookies(headers: &[Header], received: Option<OffsetDateTime>) -> Value {
    let mut cookies = Vec::new();
    for line in headers.iter().filter(|h| h.name.eq_ignore_ascii_case("set-cookie")) {
        let text = text_of(&line.value);
        let mut parts = text.split(';').map(str::trim);
        let Some((name, value)) = parts.next().map(|first| first.split_once('=').unwrap_or((first, ""))) else { continue };
        let mut cookie = Map::new();
        cookie.insert("name".into(), name.trim().into());
        cookie.insert("value".into(), value.trim().into());
        let (mut path, mut domain, mut expires, mut http_only, mut secure, mut same_site) = (None, None, None, false, false, None);
        for attribute in parts {
            let (key, said) = attribute.split_once('=').map_or((attribute, ""), |(key, said)| (key.trim(), said.trim()));
            match key.to_ascii_lowercase().as_str() {
                "path" => path = Some(said.to_string()),
                "domain" => domain = Some(said.to_string()),
                "expires" => expires = OffsetDateTime::parse(said, &time::format_description::well_known::Rfc2822).ok().map(har_time).or(expires),
                "max-age" => expires = said.parse::<i64>().ok().zip(received).map(|(seconds, at)| har_time(at + time::Duration::seconds(seconds))).or(expires),
                "httponly" => http_only = true,
                "secure" => secure = true,
                "samesite" => same_site = Some(said.to_string()),
                _ => {}
            }
        }
        if let Some(path) = path {
            cookie.insert("path".into(), path.into());
        }
        if let Some(domain) = domain {
            cookie.insert("domain".into(), domain.into());
        }
        if let Some(expires) = expires {
            cookie.insert("expires".into(), expires.into());
        }
        cookie.insert("httpOnly".into(), http_only.into());
        cookie.insert("secure".into(), secure.into());
        if let Some(same_site) = same_site {
            cookie.insert("sameSite".into(), same_site.into());
        }
        cookies.push(Value::Object(cookie));
    }
    Value::Array(cookies)
}

fn request(reader: &SessionReader, raw: &RawExchange, body: &Body) -> Value {
    let url = raw.url.split('#').next().unwrap_or_default();
    let query = url.split_once('?').map_or("", |(_, query)| query);
    let head_size = raw.req_head.as_deref().and_then(|name| std::fs::metadata(reader.dir().join(name)).ok()).map_or(-1, |meta| meta.len() as i64);
    let mut request = Map::new();
    request.insert("method".into(), raw.method.clone().into());
    request.insert("url".into(), url.into());
    request.insert("httpVersion".into(), har_version(&raw.proto).into());
    request.insert("headers".into(), header_list(&raw.req_headers));
    request.insert("queryString".into(), Value::Array(pairs_of(query, false)));
    request.insert("cookies".into(), request_cookies(&raw.req_headers));
    request.insert("headersSize".into(), head_size.into());
    request.insert("bodySize".into(), (raw.req_bytes as i64).into());
    let mime = header_text(&raw.req_headers, "content-type").unwrap_or_default();
    let post = match body {
        Body::Here(bytes) if bytes.is_empty() => None,
        Body::Here(bytes) if crate::curl::is_text(bytes) => {
            let text = text_of(bytes);
            let mut post = json!({"mimeType": mime, "text": text});
            if mime.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded") {
                post["params"] = Value::Array(pairs_of(&text, true));
            }
            Some(post)
        }
        Body::Here(bytes) => Some(json!({"mimeType": mime, "text": BASE64.encode(bytes), "_encoding": "base64"})),
        Body::TooLarge(size) => Some(json!({"mimeType": mime, "text": "", "_omitted": size})),
    };
    if let Some(post) = post {
        request.insert("postData".into(), post);
    }
    Value::Object(request)
}

/// The response, and the body as it came when `content` has it otherwise (decoded).
fn response(raw: &RawExchange, body: &Body, version: &str, received: Option<OffsetDateTime>) -> (Value, Option<Value>) {
    let headers = &raw.res_headers;
    let mime = header_text(headers, "content-type").unwrap_or_else(|| "x-unknown".to_string());
    let mut content = Map::new();
    let mut as_received = None;
    match body {
        _ if raw.status == 0 => {
            content.insert("size".into(), 0.into());
            content.insert("mimeType".into(), mime.into());
        }
        Body::TooLarge(size) => {
            content.insert("size".into(), (*size as i64).into());
            content.insert("mimeType".into(), mime.into());
            content.insert("_omitted".into(), (*size).into());
        }
        Body::Here(bytes) => {
            let coding = header_text(headers, "content-encoding").map(|coding| coding.trim().to_ascii_lowercase()).filter(|coding| !coding.is_empty() && coding != "identity");
            let decoded = coding.as_ref().and_then(|coding| match crate::render::decode_body(Some(coding.as_bytes()), bytes, EXPORT_BODY_CAP as usize + 1) {
                Some((_, Some(decoded))) if decoded.len() as u64 <= EXPORT_BODY_CAP => Some(decoded),
                _ => None,
            });
            let shown = decoded.as_deref().unwrap_or(bytes);
            content.insert("size".into(), (shown.len() as i64).into());
            content.insert("mimeType".into(), mime.into());
            if decoded.is_some() {
                content.insert("compression".into(), (shown.len() as i64 - bytes.len() as i64).into());
                as_received = Some(json!({"encoding": "base64", "text": BASE64.encode(bytes)}));
            } else if coding.is_some() && !bytes.is_empty() {
                // The coding could not be undone: what is here is what came, said so.
                content.insert("_coding_not_undone".into(), coding.clone().into());
            }
            if !shown.is_empty() {
                match crate::curl::is_text(shown) {
                    true => {
                        content.insert("text".into(), text_of(shown).into());
                    }
                    false => {
                        content.insert("text".into(), BASE64.encode(shown).into());
                        content.insert("encoding".into(), "base64".into());
                    }
                }
            }
        }
    }
    let status_text = match (raw.status, version.starts_with("http/1")) {
        (0, _) | (_, false) => "",
        (status, true) => crate::listener::reason_phrase(status),
    };
    let mut response = Map::new();
    response.insert("status".into(), raw.status.into());
    response.insert("statusText".into(), status_text.into());
    response.insert("httpVersion".into(), version.into());
    response.insert("headers".into(), header_list(headers));
    response.insert("cookies".into(), response_cookies(headers, received));
    response.insert("content".into(), Value::Object(content));
    response.insert("redirectURL".into(), header_text(headers, "location").unwrap_or_default().into());
    response.insert("headersSize".into(), (-1).into());
    response.insert("bodySize".into(), if raw.status == 0 { (-1).into() } else { (raw.res_bytes as i64).into() });
    if let Some(error) = &raw.error {
        response.insert("_error".into(), error.clone().into());
    }
    (Value::Object(response), as_received)
}

/// The timings of a record as HAR has them, and their sum.
fn timings(t: &Timings) -> (Value, f64) {
    let known = |ms: Option<f64>| ms.unwrap_or(-1.0);
    let required = |ms: Option<f64>| ms.unwrap_or(0.0).max(0.0);
    let (blocked, dns, connect, ssl) = (known(t.blocked), known(t.dns), known(t.connect), known(t.tls));
    let (send, wait, receive) = (required(t.send), required(t.wait), required(t.receive));
    let time = [blocked, dns, connect, send, wait, receive].iter().map(|ms| ms.max(0.0)).sum();
    (json!({"blocked": blocked, "dns": dns, "ssl": ssl, "connect": connect, "send": send, "wait": wait, "receive": receive}), time)
}

/// A header list as the record keeps one, `[[name, value], …]`, the values as text.
fn lines(headers: &[Header]) -> Value {
    Value::Array(headers.iter().map(|h| json!([h.name, text_of(&h.value)])).collect())
}

/// What a connection's record says that a HAR reader may want: who, how, as what.
fn connection(reader: &SessionReader, id: u64) -> Value {
    let Ok(record) = reader.connection_json(id).map(|text| serde_json::from_str::<Value>(&text).unwrap_or(Value::Null)) else { return json!({"id": id}) };
    let mut said = Map::new();
    said.insert("id".into(), id.into());
    for key in ["client", "process", "target", "via", "transport", "alpn", "identity"] {
        if let Some(value) = record.get(key).filter(|value| !value.is_null()) {
            said.insert(key.into(), value.clone());
        }
    }
    for key in ["ja3", "ja4"] {
        if let Some(value) = record["client_hello"].get(key).filter(|value| !value.is_null()) {
            said.insert(key.into(), value.clone());
        }
    }
    Value::Object(said)
}

/// Chrome's `_webSocketMessages`: each message, its direction, its time in seconds since
/// 1970, its opcode, its data (base64 for a binary one).
fn websocket_messages(reader: &SessionReader, seq: u64) -> Option<Value> {
    if !reader.ws_path(seq).is_file() {
        return None;
    }
    let messages = reader.ws_messages(seq, crate::ws::Keep::VIEW).ok()?;
    Some(Value::Array(
        messages
            .iter()
            .map(|message| {
                let time = parse_time(&message.time).map_or(0.0, |t| t.unix_timestamp_nanos() as f64 / 1e9);
                let data = match (message.opcode, std::str::from_utf8(&message.data)) {
                    (1, Ok(text)) => text.to_string(),
                    _ => BASE64.encode(&message.data),
                };
                json!({"type": if message.from_client { "send" } else { "receive" }, "time": time, "opcode": message.opcode, "data": data})
            })
            .collect(),
    ))
}

fn entry(reader: &SessionReader, seq: u64, marks: &crate::marks::Marks, connections: &mut HashMap<u64, Value>) -> io::Result<Value> {
    let raw = reader.raw(seq)?;
    let (req_body, res_body) = (Body::read(&reader.request_body_path(seq))?, Body::read(&reader.response_body_path(seq))?);
    let version = har_version(&raw.proto);
    let started = parse_time(&raw.start);
    let received = raw.headers_at.as_deref().and_then(parse_time).or(started);
    let (timings, time) = timings(&raw.timings);
    let (response, as_received) = response(&raw, &res_body, version, received);

    let mut ours = Map::new();
    ours.insert("seq".into(), seq.into());
    ours.insert("client".into(), raw.client.clone().into());
    ours.insert("conn".into(), raw.conn.into());
    ours.insert("stream".into(), raw.stream.into());
    ours.insert("proto".into(), raw.proto.clone().into());
    ours.insert("upstream".into(), raw.upstream.clone().into());
    ours.insert("identity".into(), raw.identity.clone().into());
    ours.insert("outcome".into(), raw.outcome.clone().into());
    ours.insert("error".into(), raw.error.clone().into());
    ours.insert("rules".into(), raw.rules.clone().into());
    ours.insert("notes".into(), raw.notes.clone().into());
    if let Some(repeat_of) = raw.repeat_of {
        ours.insert("repeat_of".into(), repeat_of.into());
    }
    // How long the exchange took, beginning to end: more than `time` says where a phase
    // is not known (an exchange that failed after a while).
    if let Some((start, end)) = started.zip(raw.end.as_deref().and_then(parse_time)) {
        ours.insert("ms".into(), json!(((end - start).as_seconds_f64() * 1000.0).round().max(0.0) as u64));
    }
    if let Some(id) = raw.conn {
        let said = connections.entry(id).or_insert_with(|| connection(reader, id)).clone();
        ours.insert("connection".into(), said);
    }
    if let Some(mark) = marks.entries.get(&seq).filter(|mark| !mark.is_empty()) {
        ours.insert("marks".into(), json!({"bookmark": mark.bookmark, "highlight": mark.highlight, "strike": mark.strike}));
    }
    if raw.req_headers_normalised {
        ours.insert("req_headers_normalised".into(), true.into());
    }
    if !raw.req_trailers.is_empty() {
        ours.insert("request_trailers".into(), lines(&raw.req_trailers));
    }
    if !raw.res_trailers.is_empty() {
        ours.insert("response_trailers".into(), lines(&raw.res_trailers));
    }
    if let Some(sent) = &raw.sent {
        ours.insert("sent".into(), json!({"method": sent.method, "url": sent.url, "headers": lines(&sent.headers)}));
    }
    if let Some(delivered) = &raw.delivered {
        ours.insert("delivered".into(), json!({"status": delivered.status, "headers": lines(&delivered.headers)}));
    }
    if let Some(as_received) = as_received {
        ours.insert("body_as_received".into(), as_received);
    }

    let mut entry = Map::new();
    entry.insert("cache".into(), json!({}));
    if let Some(conn) = raw.conn {
        entry.insert("connection".into(), conn.to_string().into());
    }
    entry.insert("request".into(), request(reader, &raw, &req_body));
    entry.insert("response".into(), response);
    if let Some(addr) = raw.remote_addr.as_deref().and_then(|addr| addr.parse::<SocketAddr>().ok()) {
        entry.insert("serverIPAddress".into(), addr.ip().to_string().into());
    }
    entry.insert("startedDateTime".into(), started.map(har_time).unwrap_or_else(|| raw.start.clone()).into());
    entry.insert("time".into(), json!(time));
    entry.insert("timings".into(), timings);
    entry.insert("_geist".into(), Value::Object(ours));
    if let Some(messages) = websocket_messages(reader, seq) {
        entry.insert("_webSocketMessages".into(), messages);
    }
    Ok(Value::Object(entry))
}

/// Writes exchanges of the session `reader` reads as a HAR 1.2 log to `out`: every one
/// (`None`), or those of `seqs`, in that order. A number the session does not have, or a
/// tunnel's, is an error before anything is written. Returns how many entries were written.
///
/// One entry is in memory at a time.
pub fn export(reader: &SessionReader, seqs: Option<&[u64]>, out: &mut dyn Write) -> io::Result<usize> {
    let entries = reader.entries()?;
    let chosen: Vec<u64> = match seqs {
        None => entries.iter().filter(|entry| entry.kind == "http").map(|entry| entry.seq).collect(),
        Some(seqs) => {
            // Looked up, not searched for: each number once.
            let by_seq: HashMap<u64, &crate::session::IndexEntry> = entries.iter().map(|entry| (entry.seq, entry)).collect();
            for seq in seqs {
                match by_seq.get(seq) {
                    None => return Err(io::Error::new(io::ErrorKind::NotFound, format!("no exchange {seq} in {}", reader.dir().display()))),
                    Some(entry) if entry.kind != "http" => {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{seq} is a {} of {}, not an exchange: a HAR has no place for it", entry.kind, reader.dir().display())));
                    }
                    Some(_) => {}
                }
            }
            seqs.to_vec()
        }
    };
    let marks = crate::marks::load(reader.dir());
    let mut connections = HashMap::new();
    let creator = serde_json::to_string(&json!({"name": "Geist", "version": env!("CARGO_PKG_VERSION")})).map_err(crate::session::json_error)?;
    write!(out, "{{\n  \"log\": {{\n    \"version\": \"1.2\",\n    \"creator\": {creator},\n    \"pages\": [],\n    \"entries\": [")?;
    for (n, seq) in chosen.iter().enumerate() {
        let entry = entry(reader, *seq, &marks, &mut connections)?;
        let text = serde_json::to_string_pretty(&entry).map_err(crate::session::json_error)?;
        out.write_all(if n == 0 { b"\n" } else { b",\n" })?;
        // Indented to its place (no JSON string holds a line break: they are escaped).
        for (i, line) in text.lines().enumerate() {
            if i > 0 {
                out.write_all(b"\n")?;
            }
            write!(out, "      {line}")?;
        }
    }
    out.write_all(if chosen.is_empty() { b"]\n  }\n}\n" } else { b"\n    ]\n  }\n}\n" })?;
    out.flush()?;
    Ok(chosen.len())
}

/// [`export`] into the file `path`. The HAR is written to a new file beside it, the user's
/// alone (0600: like the session, it holds cookies and passwords in clear text), and moved
/// into its place when it is whole: what was at `path` (a file of other permissions, a
/// link) is replaced, never written through, and a reader never meets half a file. When
/// the export fails, what was at `path` is left as it was and the new file goes.
pub fn export_file(reader: &SessionReader, seqs: Option<&[u64]>, path: &Path) -> io::Result<usize> {
    use std::os::unix::fs::OpenOptionsExt as _;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let name = path.file_name().ok_or_else(|| named(io::Error::new(io::ErrorKind::InvalidInput, "no file name")))?.to_string_lossy().into_owned();
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut attempts = 0;
    let (beside, file) = loop {
        let beside = dir.join(format!(".{name}.{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&beside) {
            Ok(file) => break (beside, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 100 => attempts += 1,
            Err(e) => return Err(named(e)),
        }
    };
    let mut out = io::BufWriter::new(file);
    let written = export(reader, seqs, &mut out).and_then(|n| {
        let file = out.into_inner().map_err(|e| named(e.into_error()))?;
        file.sync_all().map_err(named)?;
        std::fs::rename(&beside, path).map_err(named)?;
        Ok(n)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    written
}

// ── Import ──────────────────────────────────────────────────────────────────────────────────
//
// The file is read as it is parsed, an entry at a time: an entry is taken as the fields the
// import uses ([`Entry`]) and everything else in it is passed over unread, never kept. A
// field of another type than the one wanted is as good as absent: an odd field costs its
// entry what it would have said, never the entry or the file. The file is read twice: once
// to see that it is a HAR, who wrote it and how many entries it has, before anything is
// made; then to import its entries, one by one.

/// A value of the file's: taken when it is of the kind wanted, and nothing otherwise.
struct Loose<T>(Option<T>);

/// What a value of the file's can be taken as. Whatever is not wanted is nothing.
trait FromAny: Sized {
    fn from_str(_: &str) -> Option<Self> {
        None
    }
    fn from_u64(_: u64) -> Option<Self> {
        None
    }
    fn from_i64(_: i64) -> Option<Self> {
        None
    }
    fn from_f64(_: f64) -> Option<Self> {
        None
    }
    fn from_bool(_: bool) -> Option<Self> {
        None
    }
    fn from_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Option<Self>, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }
    fn from_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<Option<Self>, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

struct LooseVisitor<T>(std::marker::PhantomData<T>);

impl<'de, T: FromAny> Visitor<'de> for LooseVisitor<T> {
    type Value = Loose<T>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Loose<T>, E> {
        Ok(Loose(T::from_bool(v)))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Loose<T>, E> {
        Ok(Loose(T::from_i64(v)))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Loose<T>, E> {
        Ok(Loose(T::from_u64(v)))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Loose<T>, E> {
        Ok(Loose(T::from_f64(v)))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Loose<T>, E> {
        Ok(Loose(T::from_str(v)))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Loose<T>, E> {
        Ok(Loose(None))
    }
    fn visit_none<E: de::Error>(self) -> Result<Loose<T>, E> {
        Ok(Loose(None))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Loose<T>, A::Error> {
        Ok(Loose(T::from_seq(seq)?))
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Loose<T>, A::Error> {
        Ok(Loose(T::from_map(map)?))
    }
}

impl<'de, T: FromAny> Deserialize<'de> for Loose<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(LooseVisitor(std::marker::PhantomData))
    }
}

impl FromAny for String {
    fn from_str(v: &str) -> Option<Self> {
        Some(v.to_string())
    }
}

/// A number, as `Value::as_f64` takes one.
impl FromAny for f64 {
    fn from_u64(v: u64) -> Option<Self> {
        Some(v as f64)
    }
    fn from_i64(v: i64) -> Option<Self> {
        Some(v as f64)
    }
    fn from_f64(v: f64) -> Option<Self> {
        Some(v)
    }
}

/// A whole number of no sign, as `Value::as_u64` takes one.
impl FromAny for u64 {
    fn from_u64(v: u64) -> Option<Self> {
        Some(v)
    }
}

impl FromAny for bool {
    fn from_bool(v: bool) -> Option<Self> {
        Some(v)
    }
}

/// A list: its members of the kind wanted, in order; the others left out.
impl<T: FromAny> FromAny for Vec<T> {
    fn from_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Option<Self>, A::Error> {
        let mut out = Vec::new();
        while let Some(Loose(item)) = seq.next_element::<Loose<T>>()? {
            out.extend(item);
        }
        Ok(Some(out))
    }
}

/// An object of the file's as the fields wanted: `name: Type = "key"`. A key named twice
/// is taken as the last one says (as a parser into values takes it); any other key is
/// passed over.
macro_rules! loose_object {
    ($(#[$meta:meta])* struct $name:ident { $($field:ident: $ty:ty = $key:literal),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Default)]
        struct $name {
            $($field: Option<$ty>,)*
        }

        impl FromAny for $name {
            fn from_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<Option<Self>, A::Error> {
                let mut out = $name::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        $($key => out.$field = map.next_value::<Loose<$ty>>()?.0,)*
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(Some(out))
            }
        }
    };
}

loose_object! {
    /// `{"name": …, "value": …}`: a header, a form field.
    struct Pair { name: String = "name", value: String = "value" }
}

/// A member of `postData.params`: any value is one (what is no object is an empty one).
#[derive(Default)]
struct Param(Pair);

impl FromAny for Param {
    fn from_str(_: &str) -> Option<Self> {
        Some(Param::default())
    }
    fn from_u64(_: u64) -> Option<Self> {
        Some(Param::default())
    }
    fn from_i64(_: i64) -> Option<Self> {
        Some(Param::default())
    }
    fn from_f64(_: f64) -> Option<Self> {
        Some(Param::default())
    }
    fn from_bool(_: bool) -> Option<Self> {
        Some(Param::default())
    }
    fn from_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Option<Self>, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Some(Param::default()))
    }
    fn from_map<'de, A: MapAccess<'de>>(map: A) -> Result<Option<Self>, A::Error> {
        Ok(Some(Param(Pair::from_map(map)?.unwrap_or_default())))
    }
}

/// `[name, value]`, a header line of a record's (a `_geist` field): both text, or none.
struct Line(String, String);

impl FromAny for Line {
    fn from_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Option<Self>, A::Error> {
        let name = seq.next_element::<Loose<String>>()?.and_then(|Loose(name)| name);
        let value = seq.next_element::<Loose<String>>()?.and_then(|Loose(value)| value);
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(name.zip(value).map(|(name, value)| Line(name, value)))
    }
}

loose_object! {
    struct PostData { encoding_ours: String = "_encoding", encoding: String = "encoding", text: String = "text", params: Vec<Param> = "params" }
}

loose_object! {
    struct Request { method: String = "method", url: String = "url", version: String = "httpVersion", headers: Vec<Pair> = "headers", post: PostData = "postData" }
}

loose_object! {
    struct Content { text: String = "text", encoding: String = "encoding" }
}

loose_object! {
    struct Response { version: String = "httpVersion", status: u64 = "status", headers: Vec<Pair> = "headers", content: Content = "content", error: String = "_error" }
}

loose_object! {
    struct TimingsSaid {
        blocked: f64 = "blocked", dns: f64 = "dns", connect: f64 = "connect", ssl: f64 = "ssl",
        send: f64 = "send", wait: f64 = "wait", receive: f64 = "receive",
    }
}

loose_object! {
    struct AsReceived { text: String = "text" }
}

loose_object! {
    struct MarksSaid { bookmark: bool = "bookmark", highlight: String = "highlight", strike: bool = "strike" }
}

loose_object! {
    /// `_geist`: what only this program writes.
    struct Ours {
        proto: String = "proto",
        req_headers_normalised: bool = "req_headers_normalised",
        notes: Vec<String> = "notes",
        rules: Vec<String> = "rules",
        identity: String = "identity",
        body_as_received: AsReceived = "body_as_received",
        request_trailers: Vec<Line> = "request_trailers",
        response_trailers: Vec<Line> = "response_trailers",
        ms: f64 = "ms",
        error: String = "error",
        outcome: String = "outcome",
        marks: MarksSaid = "marks",
    }
}

loose_object! {
    /// One entry of `log.entries`, as far as the import uses it.
    struct Entry {
        request: Request = "request",
        response: Response = "response",
        ours: Ours = "_geist",
        started: String = "startedDateTime",
        timings: TimingsSaid = "timings",
        server_ip: String = "serverIPAddress",
        time: f64 = "time",
    }
}

loose_object! {
    struct Creator { name: String = "name", version: String = "version" }
}

/// A HAR's header list as a record's: names and values as text.
fn headers_of(list: &[Pair]) -> Vec<Header> {
    list.iter().filter_map(|pair| Some(Header::new(pair.name.as_deref()?, pair.value.as_deref().unwrap_or_default().as_bytes()))).collect()
}

/// A record's header list out of a `_geist` field.
fn lines_of(list: &[Line]) -> Vec<Header> {
    list.iter().map(|Line(name, value)| Header::new(name, value.as_bytes())).collect()
}

/// A body given as text, base64 when `base64`: its bytes, or why they are not taken.
fn body_of(text: &str, base64: bool, cap: u64, what: &str) -> Result<Vec<u8>, String> {
    // A base64 text is a third larger than its bytes: their number is known before
    // anything is decoded.
    let size = match base64 {
        true => {
            let text = text.trim();
            (text.len() as u64).div_ceil(4) * 3 - text.bytes().rev().take_while(|b| *b == b'=').count() as u64
        }
        false => text.len() as u64,
    };
    if size > cap {
        return Err(format!("the {what} of {size} bytes was not imported: it is more than {cap} bytes, the most a body read from a HAR file may be"));
    }
    match base64 {
        true => BASE64.decode(text.trim()).map_err(|e| format!("the {what} said to be base64 is not ({e}): it was not imported")),
        false => Ok(text.as_bytes().to_vec()),
    }
}

/// The longest a timing or an exchange may take in milliseconds (about 11½ days): a
/// file that says more is not believed, and the timing is taken as not known.
const MAX_MS: f64 = 1e9;

/// Milliseconds of a HAR's timing: `None` for -1 (or what is no number), and for what is
/// beyond [`MAX_MS`], which `out_of_range` then names.
fn ms(said: Option<f64>, what: &str, out_of_range: &mut Vec<String>) -> Option<f64> {
    let said = said.filter(|ms| *ms >= 0.0 && !ms.is_nan())?;
    if said.is_finite() && said < MAX_MS {
        return Some(said);
    }
    out_of_range.push(format!("{what} {said}"));
    None
}

/// Whether a time an entry says it began at is one a request can have been made at; a
/// time outside these years (the last second of the year 9999, say) is not taken.
fn believable(at: OffsetDateTime) -> bool {
    (1970..9999).contains(&at.year())
}

/// One entry into the session; the new exchange's number and its marks.
fn import_entry(session: &Arc<Session>, now: &Mutex<OffsetDateTime>, entry: &Entry, creator: &str, limits: &ImportLimits) -> Result<(u64, Option<crate::marks::Mark>), String> {
    let request = entry.request.as_ref().ok_or("it has no request")?;
    let method = request.method.as_deref().map(str::trim).filter(|method| !method.is_empty() && method.len() <= 64 && method.bytes().all(|b| b.is_ascii_graphic())).ok_or("its request has no method")?;
    let url = request.url.as_deref().map(|url| url.split('#').next().unwrap_or_default().trim()).filter(|url| !url.is_empty()).ok_or("its request has no URL")?;
    let (no_response, no_ours) = (Response::default(), Ours::default());
    let response = entry.response.as_ref().unwrap_or(&no_response);
    let ours = entry.ours.as_ref().unwrap_or(&no_ours);
    let version = [request.version.as_deref(), response.version.as_deref(), ours.proto.as_deref()].into_iter().flatten().find_map(record_version).unwrap_or("HTTP/1.1");
    // When it began, as the file says it, as long as that is a time a request can have
    // been made at; else when it is imported.
    let said_start = entry.started.as_deref().and_then(parse_time);
    let local = crate::session::local_offset();
    let believed = said_start.filter(|at| believable(*at)).and_then(|at| at.checked_to_offset(local));
    let started = believed.unwrap_or_else(|| OffsetDateTime::now_utc().checked_to_offset(local).unwrap_or_else(OffsetDateTime::now_utc));
    let set_now = |at: OffsetDateTime| *now.lock().unwrap_or_else(|e| e.into_inner()) = at;
    let mut out_of_range = Vec::new();
    let no_timings = TimingsSaid::default();
    let said = entry.timings.as_ref().unwrap_or(&no_timings);
    let given = Timings {
        blocked: ms(said.blocked, "blocked", &mut out_of_range),
        dns: ms(said.dns, "dns", &mut out_of_range),
        connect: ms(said.connect, "connect", &mut out_of_range),
        tls: ms(said.ssl, "ssl", &mut out_of_range),
        send: ms(said.send, "send", &mut out_of_range),
        wait: ms(said.wait, "wait", &mut out_of_range),
        receive: ms(said.receive, "receive", &mut out_of_range),
    };
    // `started` and less than seven times MAX_MS after it: never out of range.
    let after = |parts: &[Option<f64>]| {
        let ms = parts.iter().map(|ms| ms.unwrap_or(0.0)).sum::<f64>();
        time::Duration::checked_seconds_f64(ms / 1000.0).and_then(|later| started.checked_add(later)).unwrap_or(started)
    };

    let meta = ExchangeMeta {
        client: "imported".to_string(),
        host: crate::listener::host_of(url),
        method: method.to_string(),
        url: url.to_string(),
        proto: version.to_string(),
        upstream: format!("imported: {creator}"),
        req_headers: headers_of(request.headers.as_deref().unwrap_or_default()),
        req_headers_normalised: ours.req_headers_normalised == Some(true),
        req_head_raw: None,
        conn: None,
        stream: None,
    };
    set_now(started);
    let mut record = session.begin_repeat(meta, None).map_err(|e| e.to_string())?;
    let seq = record.seq();
    record.note(&format!("imported from a HAR file written by {creator}: what is recorded is what the file says; no connection was made, and none is on record"));
    if let (Some(text), None) = (entry.started.as_deref().filter(|_| said_start.is_some()), believed) {
        let text: String = text.chars().filter(|c| !c.is_control()).take(64).collect();
        record.note(&format!("the file says it began at {text}, which is no time a request was made at: the time it was imported is recorded in its place"));
    }
    for note in ours.notes.iter().flatten().take(1000) {
        record.note(note);
    }
    let rules: Vec<String> = ours.rules.iter().flatten().filter(|id| id.len() <= 64).cloned().collect();
    record.rules(&rules);
    if let Some(identity) = &ours.identity {
        record.identity(identity);
    }
    record.set_timings(given);

    // The request body: `postData`, its `text` as text or base64; a form given only as
    // `params` is written as a form.
    if let Some(post) = &request.post {
        let base64 = [post.encoding_ours.as_deref(), post.encoding.as_deref()].into_iter().flatten().any(|said| said.eq_ignore_ascii_case("base64"));
        let text = match &post.text {
            Some(text) => text.clone(),
            None => post.params.iter().flatten().map(|Param(p)| format!("{}={}", p.name.as_deref().unwrap_or_default(), p.value.as_deref().unwrap_or_default())).collect::<Vec<_>>().join("&"),
        };
        match body_of(&text, base64, limits.max_body, "request body") {
            Ok(body) => {
                let _ = record.request_body(&body);
            }
            Err(why) => record.note(&why),
        }
    }
    record.upstream_called();
    record.request_sent();

    let status = response.status.filter(|status| (100..=999).contains(status)).map(|status| status as u16);
    if let Some(addr) = entry.server_ip.as_deref().and_then(|ip| ip.trim_matches(['[', ']']).parse::<IpAddr>().ok()) {
        let port = crate::tls::url_target(url, if url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:")) { "https" } else { "http" }).map_or(80, |(_, port)| port);
        record.remote_addr(SocketAddr::new(addr, port));
    }
    if let Some(status) = status {
        set_now(after(&[given.blocked, given.dns, given.connect, given.send, given.wait]));
        let res_headers = headers_of(response.headers.as_deref().unwrap_or_default());
        let coding = header_text(&res_headers, "content-encoding").filter(|coding| !coding.trim().is_empty() && !coding.trim().eq_ignore_ascii_case("identity"));
        record.response_head(status, res_headers);
        let no_content = Content::default();
        let content = response.content.as_ref().unwrap_or(&no_content);
        // The body as it came over the wire, where the file has it (this program's own);
        // else what `content` has.
        let as_received = ours.body_as_received.as_ref().and_then(|body| body.text.as_deref());
        let body = match (as_received, content.text.as_deref()) {
            (Some(raw), _) => Some(body_of(raw, true, limits.max_body, "response body")),
            (None, Some(text)) => {
                let base64 = content.encoding.as_deref().is_some_and(|said| said.eq_ignore_ascii_case("base64"));
                if let Some(coding) = coding.as_deref().filter(|_| !text.is_empty()) {
                    record.note(&format!(
                        "the response's headers say content-encoding {coding}; the HAR file has the body decoded, as browsers save it, and that is what is recorded: the body is not under that coding"
                    ));
                }
                Some(body_of(text, base64, limits.max_body, "response body"))
            }
            (None, None) => None,
        };
        match body {
            Some(Ok(body)) => {
                let _ = record.response_body(&body);
            }
            Some(Err(why)) => record.note(&why),
            None => {}
        }
        record.request_trailers(lines_of(ours.request_trailers.as_deref().unwrap_or_default()));
        record.response_trailers(lines_of(ours.response_trailers.as_deref().unwrap_or_default()));
        record.response_done();
    }
    let total = ms(ours.ms.or(entry.time), "time", &mut out_of_range);
    if !out_of_range.is_empty() {
        record.note(&format!("the file says {} ms: more than {MAX_MS} ms, which is not believed and taken as not known", out_of_range.join(" ms, ")));
    }
    set_now(after(&[total]));
    let error = ours.error.as_deref().or(response.error.as_deref()).filter(|error| !error.is_empty()).map(str::to_string);
    let outcome = match (ours.outcome.as_deref(), status, error) {
        (Some("complete"), ..) => Outcome::Complete,
        (Some("incomplete" | crate::session::IN_FLIGHT), ..) => Outcome::Incomplete,
        (Some("failed"), _, error) => Outcome::Failed(error.unwrap_or_else(|| "failed".to_string())),
        (_, None, error) => Outcome::Failed(error.unwrap_or_else(|| "the HAR file has no response for this request".to_string())),
        (_, Some(_), Some(error)) => Outcome::Failed(error),
        (_, Some(_), None) => Outcome::Complete,
    };
    let _ = record.finish(outcome);
    let mark = ours.marks.as_ref().map(|said| crate::marks::Mark {
        bookmark: said.bookmark == Some(true),
        highlight: said.highlight.clone().filter(|colour| crate::marks::COLOURS.contains(&colour.as_str())),
        strike: said.strike == Some(true),
    });
    Ok((seq, mark.filter(|mark| !mark.is_empty())))
}

/// What is done with the entries of `log.entries` as the file is read.
trait OnEntries {
    fn entries<'de, A: SeqAccess<'de>>(&mut self, seq: A, found: &mut Found) -> Result<(), A::Error>;
}

/// What a pass over the file found of its shape.
#[derive(Default)]
struct Found {
    /// `log` objects, and `log.entries` lists.
    logs: usize,
    lists: usize,
    /// Who wrote the file (`log.creator`).
    creator: Option<Creator>,
    /// Why the pass was broken off, when it was for a reason of its own (not the JSON's).
    refused: Option<String>,
}

/// Counts the entries, and breaks off past `most`.
struct Count {
    entries: usize,
    most: usize,
}

impl OnEntries for Count {
    fn entries<'de, A: SeqAccess<'de>>(&mut self, mut seq: A, found: &mut Found) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {
            self.entries += 1;
            if self.entries > self.most {
                found.refused = Some(format!("it has more than {} entries, the most that is read from one file", self.most));
                return Err(de::Error::custom("too many entries"));
            }
        }
        Ok(())
    }
}

/// Takes each entry as it is read: `take` is given its index and the entry.
struct Take<F: FnMut(usize, Option<Entry>)> {
    taken: usize,
    most: usize,
    take: F,
}

impl<F: FnMut(usize, Option<Entry>)> OnEntries for Take<F> {
    fn entries<'de, A: SeqAccess<'de>>(&mut self, mut seq: A, found: &mut Found) -> Result<(), A::Error> {
        while let Some(Loose(entry)) = seq.next_element::<Loose<Entry>>()? {
            if self.taken >= self.most {
                found.refused = Some(format!("it has more than {} entries, the most that is read from one file", self.most));
                return Err(de::Error::custom("too many entries"));
            }
            (self.take)(self.taken, entry);
            self.taken += 1;
        }
        Ok(())
    }
}

/// The top of the file, `{"log": {…}}`; whatever else is in it is passed over.
struct Top<'a, W> {
    on: &'a mut W,
    found: &'a mut Found,
}

/// A value of the file's that is passed over, whatever it is.
macro_rules! passed_over {
    ($value:ty) => {
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<$value, E> {
            Ok(())
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<$value, E> {
            Ok(())
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<$value, E> {
            Ok(())
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<$value, E> {
            Ok(())
        }
        fn visit_str<E: de::Error>(self, _: &str) -> Result<$value, E> {
            Ok(())
        }
        fn visit_unit<E: de::Error>(self) -> Result<$value, E> {
            Ok(())
        }
        fn visit_none<E: de::Error>(self) -> Result<$value, E> {
            Ok(())
        }
    };
}

impl<'de, W: OnEntries> DeserializeSeed<'de> for Top<'_, W> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, W: OnEntries> Visitor<'de> for Top<'_, W> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a HAR file")
    }
    passed_over!(());
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "log" {
                map.next_value_seed(Log { on: &mut *self.on, found: &mut *self.found })?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

/// `log`: who wrote the file, and its entries.
struct Log<'a, W> {
    on: &'a mut W,
    found: &'a mut Found,
}

impl<'de, W: OnEntries> DeserializeSeed<'de> for Log<'_, W> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, W: OnEntries> Visitor<'de> for Log<'_, W> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a HAR log")
    }
    passed_over!(());
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.found.logs += 1;
        if self.found.logs > 1 {
            self.found.refused = Some("not a HAR file: it has more than one \"log\"".to_string());
            return Err(de::Error::custom("two logs"));
        }
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "creator" => self.found.creator = map.next_value::<Loose<Creator>>()?.0,
                "entries" => map.next_value_seed(Entries { on: &mut *self.on, found: &mut *self.found })?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

/// `log.entries`.
struct Entries<'a, W> {
    on: &'a mut W,
    found: &'a mut Found,
}

impl<'de, W: OnEntries> DeserializeSeed<'de> for Entries<'_, W> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, W: OnEntries> Visitor<'de> for Entries<'_, W> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a list of entries")
    }
    passed_over!(());
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
        self.found.lists += 1;
        if self.found.lists > 1 {
            self.found.refused = Some("not a HAR file: its log has more than one \"entries\" list".to_string());
            return Err(de::Error::custom("two lists"));
        }
        self.on.entries(seq, self.found)
    }
}

/// A file read to no more than `most` bytes; how many were read.
struct Bounded<R> {
    inner: R,
    read: u64,
    most: u64,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // One byte past the bound is read, to know that there is more.
        let room = usize::try_from((self.most + 1).saturating_sub(self.read)).unwrap_or(usize::MAX);
        let len = buf.len().min(room);
        let n = self.inner.read(&mut buf[..len])?;
        self.read += n as u64;
        if self.read > self.most {
            return Err(io::Error::other(format!("it grew past {} bytes while it was read", self.most)));
        }
        Ok(n)
    }
}

/// One pass over the HAR file `file`: what `on` is given of its entries, and what was
/// found of its shape. An error says why it is not a HAR file, or could not be read.
fn pass<W: OnEntries>(file: &Path, limits: &ImportLimits, on: &mut W) -> Result<Found, String> {
    let opened = crate::files::open_regular(file).map_err(|e| e.to_string())?;
    let mut reader = Bounded { inner: io::BufReader::with_capacity(64 * 1024, opened), read: 0, most: limits.max_file };
    let mut found = Found::default();
    let mut de = serde_json::Deserializer::from_reader(&mut reader);
    let read = Top { on, found: &mut found }.deserialize(&mut de).and_then(|()| de.end());
    if let Some(refused) = found.refused.take() {
        return Err(refused);
    }
    if reader.read > limits.max_file {
        return Err(format!("it grew past {} bytes while it was read", limits.max_file));
    }
    read.map_err(|e| if e.is_io() { e.to_string() } else { format!("not JSON: {e}") })?;
    if found.logs == 0 {
        return Err("not a HAR file: there is no \"log\" object".to_string());
    }
    if found.lists == 0 {
        return Err("not a HAR file: its log has no \"entries\" list".to_string());
    }
    Ok(found)
}

/// A session being made by an import: taken away again, whole, while `armed` — from the
/// moment the session is made until the import has got to its end — also when it is
/// broken off by a panic. Declared before the session, it is dropped after it: the
/// session's writer is done with the directory when it is taken away.
struct Making<'a> {
    dir: &'a Path,
    /// The directory was there (empty) before: only what is in it goes.
    existed: bool,
    armed: bool,
}

impl Drop for Making<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if !self.existed {
            // Not followed when it is a link: the link goes.
            let _ = std::fs::remove_dir_all(self.dir);
            return;
        }
        for entry in std::fs::read_dir(self.dir).into_iter().flatten().flatten() {
            let _ = match entry.file_type() {
                Ok(kind) if kind.is_dir() => std::fs::remove_dir_all(entry.path()),
                _ => std::fs::remove_file(entry.path()),
            };
        }
    }
}

/// Reads the HAR file `file` into a new session in `dir`, which must not hold anything yet.
/// What is wrong with the file as a whole (too large, not a HAR, too many entries) is an
/// error before anything is made; an entry that cannot be taken is skipped and said in
/// [`Imported::skipped`]. An import that fails after all (the file changed between the two
/// passes, the disk is full) leaves nothing of the session behind.
///
/// The file is read as it is parsed, never whole into memory: one entry at a time, and only
/// the fields the import uses.
pub fn import(file: &Path, dir: &Path, limits: &ImportLimits) -> io::Result<Imported> {
    let named = |why: String| invalid(format!("{}: {why}", file.display()));
    let size = crate::files::open_regular(file).and_then(|f| f.metadata()).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?.len();
    if size > limits.max_file {
        return Err(named(format!("it is {size} bytes, more than {}, the most a HAR file is read to", limits.max_file)));
    }
    // First what the file is, before anything is made.
    let found = pass(file, limits, &mut Count { entries: 0, most: limits.max_entries }).map_err(named)?;
    let short = |text: Option<&str>, otherwise: &str| text.unwrap_or(otherwise).chars().filter(|c| !c.is_control()).take(80).collect::<String>();
    let said = found.creator.unwrap_or_default();
    let (name, version) = (short(said.name.as_deref(), "an unknown program"), short(said.version.as_deref(), ""));
    let creator = if version.is_empty() { name.clone() } else { format!("{name} {version}") };

    // Armed once the session is made: a directory that is refused (it holds something) is
    // never touched.
    let mut making = Making { dir, existed: dir.exists(), armed: false };
    let now = Arc::new(Mutex::new(OffsetDateTime::now_utc().to_offset(crate::session::local_offset())));
    let clock = now.clone();
    let session = Session::create_with_clock(dir, Box::new(move || *clock.lock().unwrap_or_else(|e| e.into_inner())))?;
    making.armed = true;
    let (mut count, mut skipped, mut marks) = (0, Vec::new(), Vec::new());
    let mut take = Take {
        taken: 0,
        most: limits.max_entries,
        take: |n: usize, entry: Option<Entry>| {
            let imported = match &entry {
                Some(entry) => import_entry(&session, &now, entry, &creator, limits),
                None => Err("it has no request".to_string()),
            };
            match imported {
                Ok((seq, mark)) => {
                    count += 1;
                    marks.extend(mark.map(|mark| (seq, mark)));
                }
                Err(why) => skipped.push(format!("entry {n}: {why}")),
            }
        },
    };
    let read = pass(file, limits, &mut take);
    drop(take);
    drop(session);
    read.map_err(named)?;
    if !marks.is_empty() {
        crate::marks::update(dir, |all| all.entries.extend(marks))?;
    }
    let said = json!({
        "from": file.file_name().map(|name| name.to_string_lossy().into_owned()),
        "creator": {"name": name, "version": version},
        "entries": count,
        "skipped": skipped,
    });
    let mut text = serde_json::to_vec_pretty(&said).map_err(crate::session::json_error)?;
    text.push(b'\n');
    crate::session::private_file(&dir.join(IMPORTED_FILE))?.write_all(&text)?;
    making.armed = false;
    Ok(Imported { dir: dir.to_path_buf(), entries: count, skipped })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session an import was making is taken away when the import does not get to its
    /// end (an error, a panic): whole when the import made its directory, its contents
    /// alone when the directory was there (empty) before. One that got to its end, or a
    /// directory the import never made a session in, stays.
    #[test]
    fn an_import_that_does_not_end_leaves_nothing_of_its_session() {
        let tmp = tempfile::tempdir().unwrap();
        let fill = |dir: &Path| {
            std::fs::create_dir_all(dir.join("raw")).unwrap();
            std::fs::write(dir.join("index.jsonl"), b"{}\n").unwrap();
            std::fs::write(dir.join("raw/000001.res"), b"x").unwrap();
        };
        let made = tmp.path().join("made");
        fill(&made);
        drop(Making { dir: &made, existed: false, armed: true });
        assert!(!made.exists());

        let given = tmp.path().join("given");
        fill(&given);
        drop(Making { dir: &given, existed: true, armed: true });
        assert!(given.is_dir() && std::fs::read_dir(&given).unwrap().next().is_none());

        // A panic on the way is the same.
        let panicked = tmp.path().join("panicked");
        fill(&panicked);
        let unwound = std::panic::catch_unwind(|| {
            let _making = Making { dir: &panicked, existed: false, armed: true };
            panic!("an import that fails");
        });
        assert!(unwound.is_err() && !panicked.exists());

        let done = tmp.path().join("done");
        fill(&done);
        drop(Making { dir: &done, existed: false, armed: false });
        assert!(done.join("raw/000001.res").is_file());
    }
}
