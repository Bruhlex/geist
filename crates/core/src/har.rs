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
            for seq in seqs {
                match entries.iter().find(|entry| entry.seq == *seq) {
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

// ── Import ──────────────────────────────────────────────────────────────────────────────────

fn str_of<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

/// A HAR's header list as a record's: names and values as text.
fn headers_of(list: &Value) -> Vec<Header> {
    list.as_array().into_iter().flatten().filter_map(|pair| Some(Header::new(str_of(pair, "name")?, str_of(pair, "value").unwrap_or_default().as_bytes()))).collect()
}

/// A record's header list (`[[name, value], …]`) out of a `_geist` field.
fn lines_of(list: &Value) -> Vec<Header> {
    list.as_array().into_iter().flatten().filter_map(|pair| Some(Header::new(pair.get(0)?.as_str()?, pair.get(1)?.as_str()?.as_bytes()))).collect()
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

/// Milliseconds of a HAR's timing: `None` for -1 (or what is no number).
fn ms(timings: &Value, key: &str) -> Option<f64> {
    timings.get(key).and_then(Value::as_f64).filter(|ms| *ms >= 0.0 && ms.is_finite())
}

/// One entry into the session; the new exchange's number and its marks.
fn import_entry(session: &Arc<Session>, now: &Mutex<OffsetDateTime>, entry: &Value, creator: &str, limits: &ImportLimits) -> Result<(u64, Option<crate::marks::Mark>), String> {
    let request = entry.get("request").filter(|request| request.is_object()).ok_or("it has no request")?;
    let method = str_of(request, "method").map(str::trim).filter(|method| !method.is_empty() && method.len() <= 64 && method.bytes().all(|b| b.is_ascii_graphic())).ok_or("its request has no method")?;
    let url = str_of(request, "url").map(|url| url.split('#').next().unwrap_or_default().trim()).filter(|url| !url.is_empty()).ok_or("its request has no URL")?;
    let response = entry.get("response").cloned().unwrap_or(Value::Null);
    let ours = entry.get("_geist").filter(|ours| ours.is_object()).cloned().unwrap_or(Value::Null);
    let version = [str_of(request, "httpVersion"), str_of(&response, "httpVersion"), str_of(&ours, "proto")].into_iter().flatten().find_map(record_version).unwrap_or("HTTP/1.1");
    let started = str_of(entry, "startedDateTime").and_then(parse_time).unwrap_or_else(OffsetDateTime::now_utc).to_offset(crate::session::local_offset());
    let set_now = |at: OffsetDateTime| *now.lock().unwrap_or_else(|e| e.into_inner()) = at;
    let timings_said = entry.get("timings").cloned().unwrap_or(Value::Null);
    let given = Timings {
        blocked: ms(&timings_said, "blocked"),
        dns: ms(&timings_said, "dns"),
        connect: ms(&timings_said, "connect"),
        tls: ms(&timings_said, "ssl"),
        send: ms(&timings_said, "send"),
        wait: ms(&timings_said, "wait"),
        receive: ms(&timings_said, "receive"),
    };
    let after = |parts: &[Option<f64>]| started + time::Duration::seconds_f64(parts.iter().map(|ms| ms.unwrap_or(0.0)).sum::<f64>() / 1000.0);

    let meta = ExchangeMeta {
        client: "imported".to_string(),
        host: crate::listener::host_of(url),
        method: method.to_string(),
        url: url.to_string(),
        proto: version.to_string(),
        upstream: format!("imported: {creator}"),
        req_headers: headers_of(&request["headers"]),
        req_headers_normalised: ours["req_headers_normalised"] == true,
        req_head_raw: None,
        conn: None,
        stream: None,
    };
    set_now(started);
    let mut record = session.begin_repeat(meta, None).map_err(|e| e.to_string())?;
    let seq = record.seq();
    record.note(&format!("imported from a HAR file written by {creator}: what is recorded is what the file says; no connection was made, and none is on record"));
    for note in ours["notes"].as_array().into_iter().flatten().filter_map(Value::as_str).take(1000) {
        record.note(note);
    }
    let rules: Vec<String> = ours["rules"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|id| id.len() <= 64).map(str::to_string).collect();
    record.rules(&rules);
    if let Some(identity) = str_of(&ours, "identity") {
        record.identity(identity);
    }
    record.set_timings(given);

    // The request body: `postData`, its `text` as text or base64; a form given only as
    // `params` is written as a form.
    if let Some(post) = request.get("postData").filter(|post| post.is_object()) {
        let base64 = [str_of(post, "_encoding"), str_of(post, "encoding")].into_iter().flatten().any(|said| said.eq_ignore_ascii_case("base64"));
        let text = match str_of(post, "text") {
            Some(text) => text.to_string(),
            None => post["params"].as_array().into_iter().flatten().map(|p| format!("{}={}", str_of(p, "name").unwrap_or_default(), str_of(p, "value").unwrap_or_default())).collect::<Vec<_>>().join("&"),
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

    let status = response.get("status").and_then(Value::as_u64).filter(|status| (100..=999).contains(status)).map(|status| status as u16);
    if let Some(addr) = str_of(entry, "serverIPAddress").and_then(|ip| ip.trim_matches(['[', ']']).parse::<IpAddr>().ok()) {
        let port = crate::tls::url_target(url, if url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:")) { "https" } else { "http" }).map_or(80, |(_, port)| port);
        record.remote_addr(SocketAddr::new(addr, port));
    }
    if let Some(status) = status {
        set_now(after(&[given.blocked, given.dns, given.connect, given.send, given.wait]));
        let res_headers = headers_of(&response["headers"]);
        let coding = header_text(&res_headers, "content-encoding").filter(|coding| !coding.trim().is_empty() && !coding.trim().eq_ignore_ascii_case("identity"));
        record.response_head(status, res_headers);
        let content = &response["content"];
        // The body as it came over the wire, where the file has it (this program's own);
        // else what `content` has.
        let as_received = ours.get("body_as_received").and_then(|body| str_of(body, "text"));
        let body = match (as_received, str_of(content, "text")) {
            (Some(raw), _) => Some(body_of(raw, true, limits.max_body, "response body")),
            (None, Some(text)) => {
                let base64 = str_of(content, "encoding").is_some_and(|said| said.eq_ignore_ascii_case("base64"));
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
        record.request_trailers(lines_of(&ours["request_trailers"]));
        record.response_trailers(lines_of(&ours["response_trailers"]));
        record.response_done();
    }
    let total = [ours.get("ms"), entry.get("time")].into_iter().flatten().find_map(Value::as_f64).filter(|ms| *ms >= 0.0 && ms.is_finite());
    set_now(started + time::Duration::seconds_f64(total.unwrap_or(0.0) / 1000.0));
    let error = str_of(&ours, "error").or(str_of(&response, "_error")).filter(|error| !error.is_empty()).map(str::to_string);
    let outcome = match (str_of(&ours, "outcome"), status, error) {
        (Some("complete"), ..) => Outcome::Complete,
        (Some("incomplete" | crate::session::IN_FLIGHT), ..) => Outcome::Incomplete,
        (Some("failed"), _, error) => Outcome::Failed(error.unwrap_or_else(|| "failed".to_string())),
        (_, None, error) => Outcome::Failed(error.unwrap_or_else(|| "the HAR file has no response for this request".to_string())),
        (_, Some(_), Some(error)) => Outcome::Failed(error),
        (_, Some(_), None) => Outcome::Complete,
    };
    let _ = record.finish(outcome);
    let mark = ours.get("marks").map(|said| crate::marks::Mark {
        bookmark: said["bookmark"] == true,
        highlight: str_of(said, "highlight").filter(|colour| crate::marks::COLOURS.contains(colour)).map(str::to_string),
        strike: said["strike"] == true,
    });
    Ok((seq, mark.filter(|mark| !mark.is_empty())))
}

/// Reads the HAR file `file` into a new session in `dir`, which must not hold anything yet.
/// What is wrong with the file as a whole (too large, not a HAR, too many entries) is an
/// error before anything is made; an entry that cannot be taken is skipped and said in
/// [`Imported::skipped`].
pub fn import(file: &Path, dir: &Path, limits: &ImportLimits) -> io::Result<Imported> {
    let named = |why: String| invalid(format!("{}: {why}", file.display()));
    let size = crate::files::open_regular(file).and_then(|f| f.metadata()).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?.len();
    if size > limits.max_file {
        return Err(named(format!("it is {size} bytes, more than {}, the most a HAR file is read to", limits.max_file)));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    crate::files::open_regular(file)?.take(limits.max_file + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limits.max_file {
        return Err(named(format!("it grew past {} bytes while it was read", limits.max_file)));
    }
    let har: Value = serde_json::from_slice(&bytes).map_err(|e| named(format!("not JSON: {e}")))?;
    drop(bytes);
    let log = har.get("log").filter(|log| log.is_object()).ok_or_else(|| named("not a HAR file: there is no \"log\" object".to_string()))?;
    let entries = log.get("entries").and_then(Value::as_array).ok_or_else(|| named("not a HAR file: its log has no \"entries\" list".to_string()))?;
    if entries.len() > limits.max_entries {
        return Err(named(format!("it has {} entries, more than {}, the most that is read from one file", entries.len(), limits.max_entries)));
    }
    let short = |text: &str| text.chars().filter(|c| !c.is_control()).take(80).collect::<String>();
    let (name, version) = (short(str_of(&log["creator"], "name").unwrap_or("an unknown program")), short(str_of(&log["creator"], "version").unwrap_or("")));
    let creator = if version.is_empty() { name.clone() } else { format!("{name} {version}") };

    let now = Arc::new(Mutex::new(OffsetDateTime::now_utc().to_offset(crate::session::local_offset())));
    let clock = now.clone();
    let session = Session::create_with_clock(dir, Box::new(move || *clock.lock().unwrap_or_else(|e| e.into_inner())))?;
    let (mut count, mut skipped, mut marks) = (0, Vec::new(), Vec::new());
    for (n, entry) in entries.iter().enumerate() {
        match import_entry(&session, &now, entry, &creator, limits) {
            Ok((seq, mark)) => {
                count += 1;
                marks.extend(mark.map(|mark| (seq, mark)));
            }
            Err(why) => skipped.push(format!("entry {n}: {why}")),
        }
    }
    drop(session);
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
    Ok(Imported { dir: dir.to_path_buf(), entries: count, skipped })
}
