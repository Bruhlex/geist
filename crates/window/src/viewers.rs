//! What the detail pane shows of an exchange, as data: nothing of the toolkit is in here.
//!
//! A tab of an exchange is a [`Page`], made by [`page`] from what the session directory
//! holds (through `SessionReader`, as the command line reads it) and from which viewer is
//! asked for. The page is what is drawn (`detail`), copied and tested; it never holds more
//! text than the window can lay out ([`VIEW_CAP`]) and says so where it cut.
//!
//! Nothing here knows of the list or of the window's state: an exchange is its session
//! directory and its number, so the same pages show the answer to a request sent from
//! anywhere else in the window.

use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;
use geist_core::http1::{Header, header};
use geist_core::render;
use geist_core::session::{IN_FLIGHT, RawExchange, SessionReader, Timings};

use crate::window::{Tab, duration_label, size_label};

/// How much text one viewer lays out. More than this as one piece of text stalls the
/// window; the rest is said to be there and can be copied.
pub const VIEW_CAP: usize = 256 * 1024;
/// How many bytes the hex viewer shows: its text is nearly five times as long as they are.
pub const HEX_CAP: usize = 64 * 1024;
/// How many lines a table (query, form, cookies) shows.
pub const TABLE_CAP: usize = 1000;
/// A body, a frame log or a message list larger than this is never read on the window's
/// thread.
pub const WORKER_ABOVE: u64 = 4 << 20;
/// What is read at once without a second thought. Between this and [`WORKER_ABOVE`] the
/// window waits a moment for the worker before it says "loading".
pub const LIGHT: u64 = 256 * 1024;
/// How much of a body is read, and how far one is decoded: a small body that inflates to
/// gigabytes costs this much.
pub const DECODE_CAP: usize = 32 << 20;
/// The largest body that is indented as JSON.
pub const INDENT_UP_TO: usize = 2 << 20;
/// How much of a large body is read to tell what it is, when only its headers are shown.
const SNIFF: usize = 64 * 1024;

/// What a body is, for choosing its viewer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Json,
    Form,
    Text,
    Image,
    Hex,
}

/// The ways one side of an exchange can be looked at.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum Viewer {
    #[default]
    Headers,
    Query,
    Form,
    Json,
    Text,
    Hex,
    Image,
}

impl Viewer {
    pub fn title(self) -> &'static str {
        match self {
            Viewer::Headers => "Headers",
            Viewer::Query => "Query",
            Viewer::Form => "Form",
            Viewer::Json => "JSON",
            Viewer::Text => "Text",
            Viewer::Hex => "Hex",
            Viewer::Image => "Image",
        }
    }

    /// It shows the body, and so has to read all of it.
    fn of_body(self) -> bool {
        !matches!(self, Viewer::Headers | Viewer::Query)
    }
}

/// What the person has chosen in a detail pane. A viewer that does not apply to the
/// exchange shown is not forgotten: the next exchange it applies to shows it again.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ViewState {
    pub request: Viewer,
    pub response: Viewer,
    /// The WebSocket message that is open, by its place in the list.
    pub message: Option<usize>,
    /// It is shown as hex.
    pub message_hex: bool,
    /// The Request tab shows the request as it left for the site, where the rules made
    /// that another one than the client's. Off: the client's own.
    pub request_changed: bool,
    /// The Response tab shows the response as the client got it, where the rules made
    /// that another one than the site's. Off: the site's own.
    pub response_changed: bool,
    /// The rules there are now, each id with what the rule is on one line: said beside
    /// the ids of the rules that touched an exchange.
    pub rules: Arc<Vec<(String, String)>>,
}

impl ViewState {
    /// The viewer asked for on `tab`; tabs without a switch have the one.
    pub fn viewer(&self, tab: Tab) -> Viewer {
        match tab {
            Tab::Request => self.request,
            Tab::Response => self.response,
            _ => Viewer::Headers,
        }
    }

    /// Whether `tab` is asked for as the rules left it (Changed) rather than as it came.
    pub fn changed(&self, tab: Tab) -> bool {
        match tab {
            Tab::Request => self.request_changed,
            Tab::Response => self.response_changed,
            _ => false,
        }
    }

    /// What a page of `tab` depends on beside its viewer: a number that differs when the
    /// page would.
    pub fn variant(&self, tab: Tab) -> u64 {
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        match tab {
            Tab::Overview => self.rules.hash(&mut hash),
            tab => self.changed(tab).hash(&mut hash),
        }
        hash.finish()
    }
}

/// One `Set-Cookie` of a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetCookie {
    pub name: String,
    pub value: String,
    /// `Path`, `Secure`, … in the order they were sent; a flag has an empty value.
    pub attributes: Vec<(String, String)>,
}

/// A body with its content coding undone, where that could be done.
#[derive(Debug, Default)]
pub struct Decoded {
    pub bytes: Vec<u8>,
    /// What was done, or why nothing was. `None` for a body that had no coding.
    pub note: Option<String>,
}

/// One phase of an exchange's time.
#[derive(Debug, Clone, PartialEq)]
pub struct Phase {
    pub name: &'static str,
    /// `None`: not known.
    pub ms: Option<f64>,
    /// Where it begins, counted from the first phase, in milliseconds.
    pub start: f64,
}

impl Phase {
    /// How long it took, or why that is not known.
    pub fn label(&self) -> String {
        match (self.ms, self.name) {
            (Some(ms), _) => format!("{ms:.1} ms"),
            // The upstream client does not report these; where a connection had to be
            // made, their time is inside Send and Wait.
            (None, "DNS" | "Connect" | "TLS") => "not measured".to_string(),
            (None, _) => "not reached".to_string(),
        }
    }
}

/// A titled list of lines: a name, a value, and what is said beside the value.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub title: String,
    pub rows: Vec<[String; 3]>,
    /// What stands there when it has no line.
    pub empty: &'static str,
}

/// A WebSocket message as the list shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct WsMessage {
    pub index: usize,
    pub from_client: bool,
    /// `text`, `binary`, `close`, `ping`, `pong`.
    pub opcode: String,
    /// The time of day its first frame had passed, `10:14:12.070`.
    pub time: String,
    /// The payload on the wire.
    pub length: u64,
    /// The beginning of the payload on one line.
    pub preview: String,
    /// The payload, inflated where it was compressed.
    pub data: Vec<u8>,
    pub truncated: bool,
    /// Still compressed: it did not inflate.
    pub compressed: bool,
}

#[derive(Debug)]
pub enum Content {
    /// Nothing to show, and why.
    Nothing(String),
    /// Text as it is: a body, a dump, a list of frames.
    Text(String),
    /// The lines of a head: a first line and `name: value` lines.
    Head(String),
    Table(Vec<Group>),
    /// A picture's bytes; `shown` is false for a format the window cannot draw.
    Image { bytes: Arc<[u8]>, format: &'static str, shown: bool },
    Messages(Vec<WsMessage>),
    Timing { phases: Vec<Phase>, total: f64, facts: Vec<[String; 3]> },
}

/// One tab of one exchange, ready to draw.
#[derive(Debug)]
pub struct Page {
    /// The viewers the switch offers. Empty on a tab that has no switch.
    pub choices: Vec<Viewer>,
    /// The one that is shown: the one asked for where it applies.
    pub viewer: Viewer,
    /// What has to be said about the content: that it was decoded, cut, normalised.
    pub notes: Vec<String>,
    pub content: Content,
    /// What the Copy button copies, under its label: what is shown, uncut.
    pub copy: Option<(&'static str, Arc<str>)>,
    /// The rules changed this side of the exchange, and the page shows it as it came
    /// (`false`, Original) or as it went on (`true`, Changed). `None`: there is one
    /// version only, and no switch.
    pub changed: Option<bool>,
}

impl Page {
    pub fn nothing(why: impl Into<String>) -> Page {
        Page { choices: Vec::new(), viewer: Viewer::Headers, notes: Vec::new(), content: Content::Nothing(why.into()), copy: None, changed: None }
    }

    /// A page of text that is its own copy.
    fn of_text(full: String, mut notes: Vec<String>) -> Page {
        let (shown, cut) = text(full.as_bytes());
        if cut {
            notes.push(cut_note(shown.len(), full.len()));
        }
        Page { choices: Vec::new(), viewer: Viewer::Headers, notes, content: Content::Text(shown), copy: Some(("Copy", full.into())), changed: None }
    }
}

fn cut_note(shown: usize, of: usize) -> String {
    format!("showing the first {} of {}", size_label(shown as u64), size_label(of as u64))
}

/// A cut can land inside a character; that alone does not make text binary.
fn trim_partial_char(bytes: &[u8]) -> &[u8] {
    match std::str::from_utf8(bytes) {
        Err(e) if e.error_len().is_none() => &bytes[..e.valid_up_to()],
        _ => bytes,
    }
}

fn is_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(trim_partial_char(bytes)).is_ok() && !bytes.contains(&0)
}

fn is_json(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_ok()
}

/// The media type of a `content-type`, without its parameters, in lower case.
fn essence(content_type: Option<&str>) -> String {
    content_type.map(|t| t.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()).unwrap_or_default()
}

fn says_json(essence: &str) -> bool {
    essence == "application/json" || essence == "text/json" || essence.ends_with("+json")
}

/// The picture format `bytes` begin as, and whether the window can draw it.
pub fn image_format(bytes: &[u8]) -> Option<(&'static str, bool)> {
    let at = |from: usize, what: &[u8]| bytes.get(from..from + what.len()) == Some(what);
    if at(0, &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        Some(("PNG", true))
    } else if at(0, &[0xff, 0xd8, 0xff]) {
        Some(("JPEG", true))
    } else if at(0, b"GIF87a") || at(0, b"GIF89a") {
        Some(("GIF", true))
    } else if at(0, b"RIFF") && at(8, b"WEBP") {
        Some(("WebP", true))
    } else if at(0, b"BM") && at(6, &[0, 0, 0, 0]) && bytes.len() >= 26 {
        Some(("BMP", true))
    } else if at(0, &[0, 0, 1, 0]) && bytes.len() >= 22 && bytes[4] != 0 && bytes[5] == 0 {
        Some(("ICO", true))
    } else if at(4, b"ftypavif") || at(4, b"ftypavis") {
        Some(("AVIF", false))
    } else if at(4, b"ftypheic") || at(4, b"ftypheix") || at(4, b"ftypmif1") || at(4, b"ftypheif") {
        Some(("HEIC", false))
    } else if at(0, b"II*\0") || at(0, b"MM\0*") {
        Some(("TIFF", false))
    } else if at(0, &[0xff, 0x0a]) || at(0, &[0, 0, 0, 0x0c, b'J', b'X', b'L', b' ']) {
        Some(("JPEG XL", false))
    } else {
        None
    }
}

/// What a body is. The bytes decide where they contradict the header: a picture is told
/// by how it begins, bytes that are not text are hex whatever they are called, and JSON is
/// JSON without being called so.
pub fn kind_of(content_type: Option<&str>, bytes: &[u8]) -> Kind {
    kind(content_type, bytes, true)
}

/// [`kind_of`], also for the beginning of a body (`whole` false): what cannot be told
/// from a beginning (that JSON is valid to its end) is then taken on trust.
fn kind(content_type: Option<&str>, bytes: &[u8], whole: bool) -> Kind {
    if image_format(bytes).is_some() {
        return Kind::Image;
    }
    if !is_text(bytes) {
        return Kind::Hex;
    }
    let essence = essence(content_type);
    let opens = matches!(bytes.iter().find(|b| !b.is_ascii_whitespace()), Some(b'{' | b'['));
    if (says_json(&essence) || opens) && !bytes.is_empty() && (!whole || is_json(bytes)) {
        return Kind::Json;
    }
    if essence == "application/x-www-form-urlencoded" && !bytes.is_empty() {
        return Kind::Form;
    }
    Kind::Text
}

/// The body of one side of an exchange with its `content-encoding` undone, as the
/// readable files of a session have it (the core's own decoder). A body that does not
/// decode, or whose coding is not one of gzip, deflate, br and zstd, comes back as it was
/// sent, with a note that says so.
#[cfg(test)]
pub fn decoded(raw: &RawExchange, body: &[u8], response: bool) -> Decoded {
    decode_by(if response { &raw.res_headers } else { &raw.req_headers }, body, DECODE_CAP)
}

/// A body with the `content-encoding` of `headers` undone, up to `limit` bytes of it: the
/// headers of the version that is shown, where the rules made two of them.
fn decode_by(headers: &[Header], body: &[u8], limit: usize) -> Decoded {
    let coding = header(headers, "content-encoding").map(|value| value.trim_ascii()).filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case(b"identity"));
    let Some(coding) = coding.filter(|_| !body.is_empty()) else {
        return Decoded { bytes: body.to_vec(), note: None };
    };
    match render::decode_body(Some(coding), body, limit + 1) {
        Some((name, Some(mut bytes))) => {
            let mut note = format!("decoded from {name} ({} as sent)", size_label(body.len() as u64));
            if bytes.len() > limit {
                bytes.truncate(limit);
                let _ = write!(note, "; decoding stopped after {}", size_label(limit as u64));
            }
            Decoded { bytes, note: Some(note) }
        }
        Some((name, None)) => Decoded { bytes: body.to_vec(), note: Some(format!("content-encoding says {name}, but the body did not decode: shown as sent")) },
        None => {
            let note = format!("content-encoding {} is not undone here: shown as sent", String::from_utf8_lossy(coding));
            Decoded { bytes: body.to_vec(), note: Some(note) }
        }
    }
}

/// The first [`VIEW_CAP`] bytes of `bytes` as text, to the last whole character, and
/// whether that is not all of it. Bytes that are no text are shown as U+FFFD.
pub fn text(bytes: &[u8]) -> (String, bool) {
    let cut = bytes.len() > VIEW_CAP;
    let shown = trim_partial_char(&bytes[..bytes.len().min(VIEW_CAP)]);
    (String::from_utf8_lossy(shown).into_owned(), cut)
}

/// The first [`HEX_CAP`] bytes as a dump: the offset, sixteen bytes in two groups of
/// eight, and the same bytes as ASCII, a dot for what is not printable.
pub fn hex(bytes: &[u8]) -> String {
    let shown = &bytes[..bytes.len().min(HEX_CAP)];
    let mut out = String::with_capacity(shown.len().div_ceil(16) * 79);
    for (line, chunk) in shown.chunks(16).enumerate() {
        let _ = write!(out, "{:08x} ", line * 16);
        for at in 0..16 {
            if at % 8 == 0 {
                out.push(' ');
            }
            match chunk.get(at) {
                Some(byte) => {
                    let _ = write!(out, "{byte:02x} ");
                }
                None => out.push_str("   "),
            }
        }
        out.push_str(" |");
        out.extend(chunk.iter().map(|&byte| if byte.is_ascii_graphic() || byte == b' ' { byte as char } else { '.' }));
        out.push_str("|\n");
    }
    out
}

/// `%XX` and `+` undone. An escape that is none stays as it is written.
fn unescape(piece: &[u8]) -> String {
    let digit = |byte: u8| (byte as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(piece.len());
    let mut at = 0;
    while at < piece.len() {
        match piece[at] {
            b'+' => out.push(b' '),
            b'%' => match (piece.get(at + 1).copied().and_then(digit), piece.get(at + 2).copied().and_then(digit)) {
                (Some(high), Some(low)) => {
                    out.push(high << 4 | low);
                    at += 2;
                }
                _ => out.push(b'%'),
            },
            byte => out.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `a=1&b=2` as pairs, in order, duplicates kept.
fn pairs(text: &[u8]) -> Vec<(String, String)> {
    text.split(|&byte| byte == b'&')
        .filter(|piece| !piece.is_empty())
        .map(|piece| {
            let split = piece.iter().position(|&byte| byte == b'=');
            let (name, value) = split.map_or((piece, &[][..]), |at| (&piece[..at], &piece[at + 1..]));
            (unescape(name), unescape(value))
        })
        .collect()
}

/// The parameters of a URL's query, in order, duplicates kept, escapes undone.
pub fn query(url: &str) -> Vec<(String, String)> {
    let before_fragment = url.split('#').next().unwrap_or_default();
    before_fragment.split_once('?').map_or_else(Vec::new, |(_, query)| pairs(query.as_bytes()))
}

/// The fields of an `application/x-www-form-urlencoded` body, in order, duplicates kept.
pub fn form(body: &[u8]) -> Vec<(String, String)> {
    pairs(body.trim_ascii())
}

/// The cookies the request carried (every `Cookie` field, in order) and those the
/// response set (one per `Set-Cookie`).
pub fn cookies(raw: &RawExchange) -> (Vec<(String, String)>, Vec<SetCookie>) {
    let pair = |piece: &str| {
        let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
        (name.trim().to_string(), value.trim().to_string())
    };
    let fields = |headers: &[Header], name: &str| -> Vec<String> {
        headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name)).map(|h| String::from_utf8_lossy(&h.value).into_owned()).collect()
    };
    let sent = fields(&raw.req_headers, "cookie")
        .iter()
        .flat_map(|field| field.split(';').map(str::trim).filter(|piece| !piece.is_empty()).map(pair).collect::<Vec<_>>())
        .collect();
    let set = fields(&raw.res_headers, "set-cookie")
        .iter()
        .filter_map(|field| {
            let mut pieces = field.split(';').map(str::trim);
            let (name, value) = pair(pieces.next().filter(|first| !first.is_empty())?);
            Some(SetCookie { name, value, attributes: pieces.filter(|piece| !piece.is_empty()).map(pair).collect() })
        })
        .collect();
    (sent, set)
}

/// The phases of an exchange laid end to end, in the order they happen, and how long the
/// known ones took together.
pub fn phases(timings: &Timings) -> (Vec<Phase>, f64) {
    let t = timings;
    let mut total = 0.0;
    let phases = [("Blocked", t.blocked), ("DNS", t.dns), ("Connect", t.connect), ("TLS", t.tls), ("Send", t.send), ("Wait", t.wait), ("Receive", t.receive)]
        .into_iter()
        .map(|(name, ms)| {
            let phase = Phase { name, ms, start: total };
            total += ms.unwrap_or(0.0);
            phase
        })
        .collect();
    (phases, total)
}

// ── The pages ───────────────────────────────────────────────────────────────────────────────

fn row(name: &str, value: impl Into<String>) -> [String; 3] {
    [name.to_string(), value.into(), String::new()]
}

/// The lines of tables as text to copy: a tab between name and value.
fn table_text(groups: &[Group]) -> String {
    let mut out = String::new();
    for (at, group) in groups.iter().enumerate() {
        if groups.len() > 1 {
            let _ = writeln!(out, "{}{}", if at > 0 { "\n" } else { "" }, group.title);
        }
        for [name, value, extra] in &group.rows {
            let _ = write!(out, "{name}\t{value}");
            if !extra.is_empty() {
                let _ = write!(out, "\t{extra}");
            }
            out.push('\n');
        }
    }
    out
}

fn table(groups: Vec<Group>, notes: Vec<String>) -> Page {
    let copy: Arc<str> = table_text(&groups).into();
    Page { choices: Vec::new(), viewer: Viewer::Headers, notes, content: Content::Table(groups), copy: Some(("Copy", copy)), changed: None }
}

/// The time of day of an RFC 3339 stamp, `10:14:02.150`.
fn time_of_day(stamp: &str) -> &str {
    stamp.get(11..23).unwrap_or(stamp)
}

fn millis_between(from: &str, to: &str) -> Option<u64> {
    let parse = |text: &str| {
        // Hours, minutes, seconds and milliseconds of the day; a run does not last days.
        let (h, m, s, ms) = (text.get(11..13)?, text.get(14..16)?, text.get(17..19)?, text.get(20..23)?);
        Some(((h.parse::<i64>().ok()? * 60 + m.parse::<i64>().ok()?) * 60 + s.parse::<i64>().ok()?) * 1000 + ms.parse::<i64>().ok()?)
    };
    let took = parse(to)? - parse(from)?;
    u64::try_from(if took < 0 { took + 86_400_000 } else { took }).ok()
}

/// The last line of the index that is about `seq`, read without parsing the others.
fn index_line(reader: &SessionReader, seq: u64) -> Option<Value> {
    let index = std::fs::read(reader.dir().join("index.jsonl")).ok()?;
    let begins = format!("{{\"seq\":{seq},");
    String::from_utf8_lossy(&index).lines().rev().filter(|line| line.starts_with(&begins)).find_map(|line| serde_json::from_str(line).ok())
}

/// How a client came, in words: a word as the record has it (`socks5`, or a tunnel's
/// upstream proxy), and a device by its name: `{"kind":"wireguard","peer":"iPhone"}` is
/// `WireGuard (iPhone)`. `None` for nothing that says it.
pub fn via_label(via: &Value) -> Option<String> {
    if let Some(word) = via.as_str() {
        return Some(word.to_string());
    }
    let peer = via["peer"].as_str()?;
    Some(match via["kind"].as_str() {
        Some("wireguard") => format!("WireGuard ({peer})"),
        Some(kind) => format!("{kind} ({peer})"),
        None => peer.to_string(),
    })
}

/// The device a client connection came from, in words (`WireGuard (iPhone)`), when its
/// record names one.
fn device_of(record: Option<&Value>) -> Option<String> {
    record.map(|record| &record["via"]).filter(|via| via["peer"].is_string()).and_then(via_label)
}

/// The record of a client connection, `raw/conn/NNNNNN.json`.
fn connection(reader: &SessionReader, conn: Option<u64>) -> Option<Value> {
    serde_json::from_str(&reader.connection_json(conn?).ok()?).ok()
}

/// One tab of the exchange `seq` of a session. `conn` is the client connection the list
/// knows it came on, for what has no record of its own to say so (a tunnel).
pub fn page(reader: &SessionReader, seq: u64, conn: Option<u64>, tab: Tab, view: &ViewState) -> Page {
    let raw = reader.raw(seq);
    if tab == Tab::Tls {
        return tls(reader, raw.as_ref().ok().and_then(|raw| raw.conn).or(conn));
    }
    let raw = match raw {
        Ok(raw) => raw,
        Err(e) => return unread(reader, seq, conn, tab, &e),
    };
    match tab {
        Tab::Overview => overview(reader, &raw, &view.rules),
        Tab::Request => side(reader, &raw, false, view.request, view.request_changed),
        Tab::Response => side(reader, &raw, true, view.response, view.response_changed),
        Tab::Cookies => cookie_page(&raw),
        Tab::Tls => tls(reader, raw.conn),
        Tab::Http2 => http2(reader, &raw),
        Tab::WebSocket => websocket(reader, &raw),
        Tab::Timing => timing(&raw),
    }
}

/// What has no `raw/NNNNNN.json`: a tunnel, which is a line of the index and nothing else.
fn unread(reader: &SessionReader, seq: u64, conn: Option<u64>, tab: Tab, why: &std::io::Error) -> Page {
    let Some(line) = index_line(reader, seq).filter(|line| line["kind"] == "tunnel") else {
        return Page::nothing(format!("Exchange {seq} cannot be read: raw/{seq:06}.json: {why}"));
    };
    if tab != Tab::Overview {
        return Page::nothing("This connection was passed through unread: the proxy saw its bytes go by and nothing of what they said.");
    }
    let text = |key: &str| line[key].as_str().unwrap_or_default().to_string();
    let bytes = |key: &str| size_label(line[key].as_u64().unwrap_or(0));
    let mut rows = vec![row("Host", text("host")), row("Client", text("client"))];
    // A device's tunnel: its connection's record says which device.
    let record = connection(reader, line["conn"].as_u64().or(conn));
    if let Some(device) = device_of(record.as_ref()).or_else(|| device_of(Some(&line))) {
        rows.push(["Via".to_string(), device, "a device that joined the proxy through WireGuard".to_string()]);
    }
    rows.push(row("Why it was not read", text("reason")));
    // A tunnel line's own `via` is the upstream proxy it went through.
    if let Some(upstream) = line["via"].as_str() {
        rows.push(row("Upstream proxy", upstream));
    }
    if let Some(conn) = line["conn"].as_u64() {
        rows.push(row("Connection", conn.to_string()));
    }
    rows.extend([row("Sent", bytes("up_bytes")), row("Received", bytes("down_bytes")), row("Started", text("t")), row("Took", duration_label(line["ms"].as_u64().unwrap_or(0)))]);
    table(vec![Group { title: "Tunnel".into(), rows, empty: "" }], Vec::new())
}

/// The rules that touched an exchange, each with what the rule is now, and what they
/// changed of it. Empty when none did.
fn rules_group(reader: &SessionReader, raw: &RawExchange, known: &[(String, String)]) -> Vec<[String; 3]> {
    let mut rows: Vec<[String; 3]> = raw
        .rules
        .iter()
        .map(|id| match known.iter().find(|(have, _)| have == id) {
            // Nobody to ask what the rules are: the id is all there is.
            _ if known.is_empty() => [id.clone(), "touched this exchange".to_string(), String::new()],
            // A recorded exchange names the rule by its place in the list of then.
            Some((_, what)) => [id.clone(), what.clone(), "as the rules are now".to_string()],
            None => [id.clone(), "a rule that is not among the rules now".to_string(), String::new()],
        })
        .collect();
    let exists = |path: PathBuf| path.is_file();
    let (sent_body, delivered_body) = (exists(reader.sent_body_path(raw.seq)), exists(reader.delivered_body_path(raw.seq)));
    let what = |head: bool, body: bool| match (head, body) {
        (true, true) => "head and body",
        (true, false) => "head",
        (false, _) => "body",
    };
    if raw.sent.is_some() || sent_body {
        rows.push(["Request".to_string(), format!("changed before it left: {}", what(raw.sent.is_some(), sent_body)), "Request, Changed shows what the site saw".to_string()]);
    }
    if raw.delivered.is_some() || delivered_body {
        rows.push(["Response".to_string(), format!("changed before it was delivered: {}", what(raw.delivered.is_some(), delivered_body)), "Response, Changed shows what the client got".to_string()]);
    }
    rows
}

/// How the note begins that says how an HTTP/3 request went on to the site (`listener.rs`).
const WENT_ON: &str = "the client spoke HTTP/3 to the proxy; the request went to the site ";

fn overview(reader: &SessionReader, raw: &RawExchange, known: &[(String, String)]) -> Page {
    let record = connection(reader, raw.conn);
    let record = record.as_ref();
    let mut exchange = vec![row("URL", &raw.url), row("Method", &raw.method)];
    exchange.push(row("Status", if raw.status == 0 { "none: no response head came".to_string() } else { raw.status.to_string() }));
    exchange.push(match (&raw.error, raw.outcome.as_str()) {
        (Some(error), outcome) => ["Outcome".to_string(), outcome.to_string(), error.clone()],
        (None, IN_FLIGHT) => ["Outcome".to_string(), IN_FLIGHT.to_string(), "no end is on record: it is still under way, or the proxy stopped first".to_string()],
        (None, outcome) => row("Outcome", outcome),
    });
    exchange.push(row("Protocol", &raw.proto));
    // How an HTTP/3 request went on to the site, as the proxy noted when the site answered.
    if raw.proto == "HTTP/3" {
        exchange.push(match raw.notes.iter().find_map(|note| note.strip_prefix(WENT_ON)) {
            Some(how) => {
                let (how, more) = how.split_once(" (").unwrap_or((how, ""));
                ["To the site".to_string(), how.to_string(), more.replacen(')', "", 1)]
            }
            None => ["To the site".to_string(), "not on record".to_string(), "no answer came from the site".to_string()],
        });
    }

    let mut client = vec![row("Client", &raw.client)];
    let device = device_of(record);
    if let Some(device) = &device {
        client.push(["Via".to_string(), device.clone(), "a device that joined the proxy through WireGuard".to_string()]);
    }
    // The browser the proxy launched: its resolver rule sent it to the proxy's port.
    match record.and_then(|record| record["via"].as_str()) {
        Some("browser") => client.push(["Via".to_string(), "the launched browser".to_string(), "TLS on the proxy's port without CONNECT: the browser's resolver rule sends every host there".to_string()]),
        Some("h3") => client.push(["Via".to_string(), "the HTTP/3 listener".to_string(), "QUIC on this machine, from the browser the proxy launches".to_string()]),
        _ => {}
    }
    match record.map(|record| &record["process"]).filter(|process| process["pid"].is_u64()) {
        _ if device.is_some() => client.push(["Process".to_string(), "none: a device".to_string(), "its traffic came through the tunnel, not from a program of this machine".to_string()]),
        Some(process) => client.push([
            "Process".to_string(),
            format!("{} (pid {})", process["name"].as_str().unwrap_or_default(), process["pid"]),
            process["path"].as_str().unwrap_or_default().to_string(),
        ]),
        // QUIC comes as datagrams: whose they are is not looked for.
        None if record.is_some_and(|record| record["transport"] == "quic") => client.push(["Process".to_string(), "not known".to_string(), "a QUIC client: the program behind UDP datagrams is not looked for".to_string()]),
        None => client.push(["Process".to_string(), "not known".to_string(), "the client is not a program of this machine and user, or had gone when it was looked for".to_string()]),
    }
    client.push(row("Site address", raw.remote_addr.clone().unwrap_or_else(|| "not on record".to_string())));

    let mut connection = Vec::new();
    match (raw.conn, raw.stream) {
        (Some(conn), Some(stream)) => connection.push(row("Connection", format!("{conn}, stream {stream}"))),
        (Some(conn), None) => connection.push(row("Connection", conn.to_string())),
        (None, _) => connection.push(["Connection".to_string(), "not on record".to_string(), "it came on the proxy port as plain HTTP, or the session is from before connections were recorded".to_string()]),
    }
    let identity = record.map(|record| &record["identity"]).filter(|identity| identity.is_object());
    let shown = raw.identity.clone().or_else(|| identity.and_then(|identity| identity["kind"].as_str().map(str::to_string)));
    connection.push([
        "Identity".to_string(),
        shown.unwrap_or_else(|| "not decided".to_string()),
        identity.and_then(|identity| identity["why"].as_str()).unwrap_or_default().to_string(),
    ]);
    connection.push(row("Upstream setting", &raw.upstream));
    if let Some(hello) = record.map(|record| &record["client_hello"]).filter(|hello| hello.is_object()) {
        connection.push(row("JA3", hello["ja3_hash"].as_str().unwrap_or_default()));
        connection.push(row("JA4", hello["ja4"].as_str().unwrap_or_default()));
    }
    if let Some(fingerprint) = record.and_then(|record| record["h2"]["fingerprint"].as_str()) {
        connection.push(row("HTTP/2 fingerprint", fingerprint));
    }

    let coding = |headers: &[Header]| header(headers, "content-encoding").map(|value| String::from_utf8_lossy(value).trim().to_string()).unwrap_or_default();
    let sizes = vec![
        ["Request body".to_string(), size_label(raw.req_bytes), coding(&raw.req_headers)],
        ["Response body".to_string(), size_label(raw.res_bytes), coding(&raw.res_headers)],
    ];

    let mut times = vec![row("Started", &raw.start)];
    if let Some(at) = &raw.headers_at {
        let after = millis_between(&raw.start, at).map(|ms| format!("after {}", duration_label(ms))).unwrap_or_default();
        times.push(["Response head".to_string(), at.clone(), after]);
    }
    if let Some(end) = &raw.end {
        let after = millis_between(&raw.start, end).map(|ms| format!("after {}", duration_label(ms))).unwrap_or_default();
        times.push(["Ended".to_string(), end.clone(), after]);
    }

    let mut groups = vec![
        Group { title: "Exchange".into(), rows: exchange, empty: "" },
        Group { title: "Client".into(), rows: client, empty: "" },
        Group { title: "Connection".into(), rows: connection, empty: "" },
        Group { title: "Size".into(), rows: sizes, empty: "" },
        Group { title: "Time".into(), rows: times, empty: "" },
    ];
    let ruled = rules_group(reader, raw, known);
    if !ruled.is_empty() {
        // Under the exchange itself: what was done to it comes before who sent it.
        groups.insert(1, Group { title: "Rules".into(), rows: ruled, empty: "" });
    }
    // The note an in-flight file carries about itself is for whoever reads that file.
    let notes: Vec<[String; 3]> = raw.notes.iter().filter(|note| !note.starts_with("in flight: ") && !note.starts_with(WENT_ON)).map(|note| row("Note", note)).collect();
    if !notes.is_empty() {
        groups.push(Group { title: "Notes".into(), rows: notes, empty: "" });
    }
    table(groups, Vec::new())
}

/// The head of one side as its lines, and what has to be said about them.
fn head(reader: &SessionReader, raw: &RawExchange, response: bool) -> (String, Vec<String>) {
    let mut notes = Vec::new();
    let mut text;
    if response {
        text = format!("{}\n{}", raw.status, render::headers_text(&raw.res_headers));
        if raw.res_headers_normalised {
            notes.push("header names and order as the upstream client handed them over (normalised): the site's own spelling and order are not on record".to_string());
        }
        if !raw.res_trailers.is_empty() {
            let _ = write!(text, "\nTrailers\n{}", render::headers_text(&raw.res_trailers));
        }
        return (text, notes);
    }
    // HTTP/1: the head's own bytes are on record, and they are what is shown.
    let bytes = raw.req_head.as_deref().and_then(|name| Some((geist_core::files::read_regular(&reader.dir().join(name)).ok()?, name)));
    match bytes {
        Some((bytes, name)) => {
            text = render::head_text(&bytes);
            notes.push(format!("header lines as the client sent them; the head byte for byte is in {name}"));
        }
        None => text = format!("{} {}\n{}", raw.method, raw.url, render::headers_text(&raw.req_headers)),
    }
    if raw.req_headers_normalised {
        notes.push("header order normalised by the proxy's HTTP/2 server: names and values are the client's, their order is not".to_string());
    }
    if !raw.req_trailers.is_empty() {
        let _ = write!(text, "\nTrailers (not sent on to the site)\n{}", render::headers_text(&raw.req_trailers));
    }
    (text, notes)
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Json => "JSON",
        Kind::Form => "a form",
        Kind::Text => "text",
        Kind::Image => "a picture",
        Kind::Hex => "not text",
    }
}

/// The head of one side as the rules left it: the request that went to the site, the
/// response the client got. `None` when the head went on as it came.
fn changed_head(raw: &RawExchange, response: bool) -> Option<(String, &[Header])> {
    if response {
        raw.delivered.as_ref().map(|head| (format!("{}\n{}", head.status, render::headers_text(&head.headers)), head.headers.as_slice()))
    } else {
        raw.sent.as_ref().map(|head| (format!("{} {}\n{}", head.method, head.url, render::headers_text(&head.headers)), head.headers.as_slice()))
    }
}

/// The Request or the Response tab. With `changed`, as the rules left that side, where
/// they changed it; otherwise as it came.
fn side(reader: &SessionReader, raw: &RawExchange, response: bool, wanted: Viewer, changed: bool) -> Page {
    // What the rules made of this side: its head, its body, or both.
    let changed_body = Some(if response { reader.delivered_body_path(raw.seq) } else { reader.sent_body_path(raw.seq) }).filter(|path| path.is_file());
    let new_head = changed_head(raw, response);
    let versions = new_head.is_some() || changed_body.is_some();
    let changed = changed && versions;
    if response && raw.headers_at.is_none() && raw.status == 0 && !versions {
        return Page::nothing(match (&raw.error, raw.outcome.as_str()) {
            (Some(error), _) => format!("No response: {error}"),
            (None, IN_FLIGHT) => "No response yet.".to_string(),
            (None, _) => "No response head came.".to_string(),
        });
    }
    let original = if response { reader.response_body_path(raw.seq) } else { reader.request_body_path(raw.seq) };
    // A body the rules did not change went on as it came: it is the original's file.
    let path = changed_body.clone().filter(|_| changed).unwrap_or(original);
    let size = std::fs::metadata(&path).map_or(0, |meta| meta.len());
    let headers: &[Header] = match (&new_head, response) {
        (Some((_, headers)), _) if changed => headers,
        (_, true) => &raw.res_headers,
        (_, false) => &raw.req_headers,
    };
    let content_type = header(headers, "content-type").map(|value| String::from_utf8_lossy(value).into_owned());
    // All of the body is read where it is shown, and where it is small. Of a large body
    // whose headers are shown, the beginning is enough to say which viewers it has.
    let whole = wanted.of_body() || size <= LIGHT;
    let mut read = Vec::new();
    let failed = match geist_core::files::open_regular(&path) {
        Ok(file) => file.take(if whole { DECODE_CAP as u64 } else { SNIFF as u64 }).read_to_end(&mut read).err(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => Some(e),
    };
    let sent = read.len();
    let body = decode_by(headers, &read, if whole { DECODE_CAP } else { 4096 });
    drop(read);
    let kind = (sent > 0).then(|| if whole { kind_of(content_type.as_deref(), &body.bytes) } else { kind(content_type.as_deref(), &body.bytes, false) });

    let mut choices = vec![Viewer::Headers];
    let params = match (&raw.sent, response) {
        (_, true) => Vec::new(),
        (Some(sent), false) if changed => query(&sent.url),
        (_, false) => query(&raw.url),
    };
    if !params.is_empty() {
        choices.push(Viewer::Query);
    }
    choices.extend_from_slice(match kind {
        Some(Kind::Form) => &[Viewer::Form, Viewer::Text, Viewer::Hex],
        Some(Kind::Json) => &[Viewer::Json, Viewer::Text, Viewer::Hex],
        Some(Kind::Text) => &[Viewer::Text, Viewer::Hex],
        Some(Kind::Image) => &[Viewer::Image, Viewer::Hex],
        Some(Kind::Hex) => &[Viewer::Hex],
        None => &[],
    });
    // The viewer asked for where it applies; else the body's own, else the headers.
    let viewer = if choices.contains(&wanted) { wanted } else { choices.iter().copied().find(|choice| choice.of_body()).unwrap_or(Viewer::Headers) };

    let mut notes = Vec::new();
    if versions {
        // Said first, on either version: which of the two anybody else saw.
        let (who, what) = if response { ("The client got", "what the site sent") } else { ("The site saw", "what the client sent") };
        let parts = match (new_head.is_some(), changed_body.is_some()) {
            (true, true) => "head and body",
            (true, false) => "the head; the body went on as it came",
            (false, _) => "the body; the head went on as it came",
        };
        notes.push(if changed {
            format!("Changed: this is what the rules made of it ({parts}). {who} this one.")
        } else {
            format!("Original: {what}. {who} the Changed one: the rules changed {parts}.")
        });
    }
    if let Some(e) = failed {
        notes.push(format!("the body could not be read: {}: {e}", path.display()));
    }
    if whole && size > DECODE_CAP as u64 && viewer.of_body() {
        notes.push(format!("only the first {} of {} were read; all of it is in {}", size_label(DECODE_CAP as u64), size_label(size), path.display()));
    }
    let (content, copy): (Content, Option<(&'static str, Arc<str>)>) = match viewer {
        Viewer::Headers => {
            let (text, said) = match &new_head {
                Some((text, _)) if changed => (text.clone(), Vec::new()),
                _ => head(reader, raw, response),
            };
            notes.extend(said);
            notes.push(match kind {
                None => "no body".to_string(),
                Some(kind) => {
                    let coding = header(headers, "content-encoding").map(|value| format!(", {}", String::from_utf8_lossy(value).trim()));
                    format!("body: {} as sent{}, {}", size_label(size), coding.unwrap_or_default(), kind_name(kind))
                }
            });
            let copy: Arc<str> = text.as_str().into();
            (Content::Head(text), Some(("Copy headers", copy)))
        }
        Viewer::Query | Viewer::Form => {
            let fields = if viewer == Viewer::Query { params } else { form(&body.bytes) };
            if viewer == Viewer::Form {
                notes.extend(body.note.clone());
            }
            let copy: String = fields.iter().map(|(name, value)| format!("{name}\t{value}\n")).collect();
            if fields.len() > TABLE_CAP {
                notes.push(format!("showing the first {TABLE_CAP} of {}", fields.len()));
            }
            let rows = fields.into_iter().take(TABLE_CAP).map(|(name, value)| [name, value, String::new()]).collect();
            let title = if viewer == Viewer::Query { "Query parameters" } else { "Form fields" };
            (Content::Table(vec![Group { title: title.into(), rows, empty: "None." }]), Some(("Copy", copy.into())))
        }
        Viewer::Json | Viewer::Text => {
            notes.extend(body.note.clone());
            let pretty = if viewer != Viewer::Json {
                None
            } else if body.bytes.len() > INDENT_UP_TO {
                notes.push(format!("too large to indent ({}): shown as sent", size_label(body.bytes.len() as u64)));
                None
            } else {
                render::indent_json(&body.bytes)
            };
            let full = pretty.unwrap_or_else(|| String::from_utf8_lossy(&body.bytes).into_owned());
            let (shown, cut) = text(full.as_bytes());
            if cut {
                notes.push(cut_note(shown.len(), full.len()));
            }
            (Content::Text(shown), Some((if viewer == Viewer::Json { "Copy JSON" } else { "Copy body" }, full.into())))
        }
        Viewer::Hex => {
            notes.extend(body.note.clone());
            if body.bytes.len() > HEX_CAP {
                notes.push(cut_note(HEX_CAP, body.bytes.len()));
            }
            let dump = hex(&body.bytes);
            let copy: Arc<str> = dump.as_str().into();
            (Content::Text(dump), Some(("Copy hex", copy)))
        }
        Viewer::Image => {
            notes.extend(body.note.clone());
            let (format, shown) = image_format(&body.bytes).unwrap_or(("unknown", false));
            notes.push(format!("{format}, {}", size_label(body.bytes.len() as u64)));
            (Content::Image { bytes: body.bytes.into(), format, shown }, None)
        }
    };
    Page { choices, viewer, notes, content, copy, changed: versions.then_some(changed) }
}

fn cookie_page(raw: &RawExchange) -> Page {
    let (sent, set) = cookies(raw);
    let mut notes = Vec::new();
    for (what, count) in [("sent", sent.len()), ("set", set.len())] {
        if count > TABLE_CAP {
            notes.push(format!("showing the first {TABLE_CAP} of {count} cookies {what}"));
        }
    }
    let attributes = |cookie: &SetCookie| {
        let list: Vec<String> = cookie.attributes.iter().map(|(name, value)| if value.is_empty() { name.clone() } else { format!("{name}={value}") }).collect();
        list.join("; ")
    };
    let groups = vec![
        Group {
            title: "Sent by the client (Cookie)".into(),
            rows: sent.into_iter().take(TABLE_CAP).map(|(name, value)| [name, value, String::new()]).collect(),
            empty: "The request carried no cookie.",
        },
        Group {
            title: "Set by the response (Set-Cookie)".into(),
            rows: set.iter().take(TABLE_CAP).map(|cookie| [cookie.name.clone(), cookie.value.clone(), attributes(cookie)]).collect(),
            empty: "The response set no cookie.",
        },
    ];
    table(groups, notes)
}

fn tls(reader: &SessionReader, conn: Option<u64>) -> Page {
    let Some(conn) = conn else {
        return Page::nothing("No client connection is on record for this exchange: it came on the proxy port as plain HTTP, or the session is from before connections were recorded.");
    };
    match reader.connection_text(conn) {
        // A QUIC connection: what QUIC adds, as a table; the text is copied.
        Ok(text) => match connection(reader, Some(conn)).filter(|record| record["transport"] == "quic") {
            Some(record) => quic_tls(conn, &record, text),
            None => Page::of_text(text, vec![format!("connection {conn}, as tls/{conn:06}.txt has it; every byte of the ClientHello is in raw/conn/{conn:06}.json")]),
        },
        Err(e) => Page::nothing(format!("tls/{conn:06}.txt cannot be read: {e}")),
    }
}

/// One line of a connection's event log as text, when it is a frame or a stream's state.
fn event_text(out: &mut String, event: &Value) {
    let time = event["t"].as_str().map_or("--:--:--.---", time_of_day);
    if event["kind"] == "gap" {
        let _ = writeln!(out, "{time}  … {} events are not in the log: {}", event["events"], event["why"].as_str().unwrap_or_default());
        return;
    }
    let stream = event["stream"].as_u64().unwrap_or(0);
    if let Some(state) = event["state"].as_str() {
        let _ = writeln!(out, "{time}       stream {stream}  state {state}");
        return;
    }
    let arrow = if event["dir"] == "in" { ">>>" } else { "<<<" };
    let _ = write!(out, "{time}  {arrow}  stream {stream}  {}", event["type"].as_str().unwrap_or("?"));
    let flags: Vec<&str> = event["flags"].as_array().map(|flags| flags.iter().filter_map(|flag| flag.as_str()).collect()).unwrap_or_default();
    if !flags.is_empty() {
        let _ = write!(out, "  {}", flags.join(" | "));
    }
    let _ = write!(out, "  {} bytes", event["length"].as_u64().unwrap_or(0));
    if let Some(increment) = event["increment"].as_u64() {
        let _ = write!(out, "  increment {increment}");
    }
    if let Some(code) = event["error_code"].as_u64() {
        let _ = write!(out, "  error code {code}");
    }
    if let Some(last) = event["last_stream"].as_u64() {
        let _ = write!(out, "  last stream {last}");
    }
    let priority = &event["priority"];
    if priority.is_object() {
        let _ = write!(out, "  priority: depends on {}, weight {}{}", priority["depends_on"], priority["weight"], if priority["exclusive"] == true { ", exclusive" } else { "" });
    }
    out.push('\n');
    if let Some(settings) = event["settings"].as_array().filter(|settings| !settings.is_empty()) {
        let list: Vec<String> = settings.iter().map(|pair| format!("{}:{}", pair[0], pair[1])).collect();
        let _ = writeln!(out, "    {}", list.join(", "));
    }
    for field in event["headers"].as_array().into_iter().flatten() {
        let value = match &field[1] {
            Value::String(text) => text.replace('\r', "\\r").replace('\n', "\\n"),
            other => format!("(not text) base64 {}", other["base64"].as_str().unwrap_or_default()),
        };
        let _ = writeln!(out, "    {}: {value}", field[0].as_str().unwrap_or_default());
    }
}

fn http2(reader: &SessionReader, raw: &RawExchange) -> Page {
    // The same tab is "HTTP/3" for HTTP/3 ([`Tab::title_for`]).
    if raw.proto == "HTTP/3" {
        return quic_packets(reader, raw);
    }
    if !raw.proto.starts_with("HTTP/2") {
        return Page::nothing(format!("This exchange was {}: there are no frames.", if raw.proto.is_empty() { "not HTTP/2" } else { &raw.proto }));
    }
    let Some(conn) = raw.conn else {
        return Page::nothing("No client connection is on record for this exchange, and so none of its frames.");
    };
    let events = match reader.connection_events(conn) {
        Ok(events) => events,
        Err(e) => return Page::nothing(format!("raw/conn/{conn:06}.events.jsonl cannot be read: {e}")),
    };
    let stream = raw.stream;
    // As the Data API selects them: an event without a stream is the connection's.
    let ours: Vec<&Value> = events
        .iter()
        .filter(|event| event["kind"] == "gap" || (event["kind"] == "h2" && [Some(0), stream].contains(&Some(event["stream"].as_u64().unwrap_or(0)))))
        .collect();
    if ours.is_empty() {
        return Page::nothing(format!("Connection {conn} has no frame of this exchange on record."));
    }
    let mut notes = vec![match stream {
        Some(stream) => format!("connection {conn}: the frames and states of stream {stream} and of the connection (stream 0), in the order they passed; >>> is from the client"),
        None => format!("connection {conn}: which stream this exchange was is not on record, so only the connection's own frames (stream 0) are shown"),
    }];
    let (mut text, mut shown) = (String::new(), 0);
    for event in &ours {
        if text.len() >= VIEW_CAP {
            break;
        }
        event_text(&mut text, event);
        shown += 1;
    }
    if shown < ours.len() {
        notes.push(format!("showing the first {shown} of {} events; all of them are in raw/conn/{conn:06}.events.jsonl", ours.len()));
    }
    let copy: Arc<str> = text.as_str().into();
    Page { choices: Vec::new(), viewer: Viewer::Headers, notes, content: Content::Text(text), copy: Some(("Copy", copy)), changed: None }
}

/// The beginning of a message's payload on one line.
fn preview(opcode: u8, data: &[u8]) -> String {
    const SHOWN: usize = 160;
    if opcode == 8 {
        return match data.get(..2) {
            Some(code) => format!("{} {}", u16::from_be_bytes([code[0], code[1]]), String::from_utf8_lossy(&data[2..])),
            None => "(no code)".to_string(),
        };
    }
    let part = trim_partial_char(&data[..data.len().min(SHOWN)]);
    if !part.is_empty() && is_text(part) {
        let mut line: String = String::from_utf8_lossy(part).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        if data.len() > part.len() {
            line.push('…');
        }
        line
    } else if data.is_empty() {
        String::new()
    } else {
        let mut line = "[binary]".to_string();
        for byte in data.iter().take(16) {
            let _ = write!(line, " {byte:02x}");
        }
        if data.len() > 16 {
            line.push_str(" …");
        }
        line
    }
}

fn websocket(reader: &SessionReader, raw: &RawExchange) -> Page {
    if !reader.ws_path(raw.seq).is_file() {
        return Page::nothing("This exchange was not upgraded to a WebSocket, or none of its frames were recorded.");
    }
    let messages = match reader.ws_messages(raw.seq, geist_core::ws::Keep::VIEW) {
        Ok(messages) => messages,
        Err(e) => return Page::nothing(format!("{} cannot be read: {e}", reader.ws_path(raw.seq).display())),
    };
    if messages.is_empty() {
        return Page::nothing("The WebSocket was opened and no frame passed.");
    }
    let from_client = messages.iter().filter(|m| m.from_client).count();
    let notes = vec![format!("{} messages: {from_client} from the client, {} from the site", messages.len(), messages.len() - from_client)];
    let list: Vec<WsMessage> = messages
        .into_iter()
        .map(|m| WsMessage {
            index: m.index,
            from_client: m.from_client,
            opcode: geist_core::ws::opcode_name(m.opcode),
            time: time_of_day(&m.time).to_string(),
            length: m.length,
            preview: preview(m.opcode, &m.data),
            data: m.data,
            truncated: m.truncated,
            compressed: m.compressed,
        })
        .collect();
    let mut copy = String::new();
    for m in &list {
        let _ = writeln!(copy, "{}\t{}\t{}\t{}\t{}", m.time, if m.from_client { "client" } else { "site" }, m.opcode, m.length, m.preview);
    }
    Page { choices: Vec::new(), viewer: Viewer::Headers, notes, content: Content::Messages(list), copy: Some(("Copy list", copy.into())), changed: None }
}

/// The payload of a message as the pane shows it under the list, and what is to be said
/// about it.
pub fn payload(message: &WsMessage, as_hex: bool) -> (String, Vec<String>) {
    let mut notes = Vec::new();
    if message.compressed {
        notes.push("still compressed: it did not inflate".to_string());
    }
    if message.truncated {
        // Cut when it was recorded (a frame over the recording's limit), or left out here:
        // of one connection's messages no more than a few tens of megabytes are held.
        notes.push(format!("not all of it is here: {} of it are (the frames in raw/ws have what was recorded)", size_label(message.data.len() as u64)));
    }
    let data = &message.data;
    // A close frame is a code and a reason, which the list tells; its bytes are for the hex.
    let binary = message.opcode == "close" || !is_text(&data[..data.len().min(VIEW_CAP)]);
    if as_hex || binary {
        if data.len() > HEX_CAP {
            notes.push(cut_note(HEX_CAP, data.len()));
        }
        return (hex(data), notes);
    }
    // JSON is what most sockets speak: indented where it is whole and not huge.
    let pretty = if data.len() <= INDENT_UP_TO && matches!(data.first(), Some(b'{' | b'[')) { render::indent_json(data) } else { None };
    let (shown, cut) = text(pretty.as_ref().map_or(data.as_slice(), |pretty| pretty.as_bytes()));
    if cut {
        notes.push(cut_note(shown.len(), pretty.map_or(data.len(), |pretty| pretty.len())));
    }
    (shown, notes)
}

fn timing(raw: &RawExchange) -> Page {
    let (phases, total) = phases(&raw.timings);
    let mut facts = vec![row("Started", &raw.start)];
    if let Some(at) = &raw.headers_at {
        facts.push(row("Response head", at));
    }
    match &raw.end {
        Some(end) => {
            facts.push(row("Ended", end));
            if let Some(ms) = millis_between(&raw.start, end) {
                facts.push(["Start to end".to_string(), duration_label(ms), "by the proxy's clock, from the request head being read".to_string()]);
            }
        }
        None => facts.push(row("Ended", "no end is on record")),
    }
    let mut copy = String::new();
    for phase in &phases {
        let _ = writeln!(copy, "{}\t{}", phase.name, phase.label());
    }
    let _ = writeln!(copy, "Total\t{total:.1} ms");
    let mut notes = Vec::new();
    if raw.timings.is_empty() {
        notes.push("no phase of this exchange was timed".to_string());
    } else {
        notes.push("DNS, connect and TLS are not measured: the upstream client does not report them, and where a connection had to be made their time is inside Send and Wait".to_string());
    }
    Page { choices: Vec::new(), viewer: Viewer::Headers, notes, content: Content::Timing { phases, total, facts }, copy: Some(("Copy", copy.into())), changed: None }
}

// ── QUIC ────────────────────────────────────────────────────────────────────────────────────

/// Bytes from hex as the record keeps them (lower or upper case, two digits a byte).
fn unhex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect()
}

/// A QUIC variable-length integer (RFC 9000 16) that is all of `bytes`.
fn varint(bytes: &[u8]) -> Option<u64> {
    let first = *bytes.first()?;
    let len = 1usize << (first >> 6);
    if bytes.len() != len {
        return None;
    }
    Some(bytes[1..].iter().fold(u64::from(first & 0x3f), |n, byte| n << 8 | u64::from(*byte)))
}

/// A QUIC version as a record keeps it (`0x00000001`), and its number where it has one.
fn quic_version(hex: &str) -> String {
    match hex {
        "0x00000001" => format!("1 ({hex})"),
        "0x6b3343cf" => format!("2 ({hex})"),
        "" => "not on record".to_string(),
        other => other.to_string(),
    }
}

/// A version of `version_information`, with GREASE said (a version of the form 0x?a?a?a?a).
fn version_word(v: u32) -> String {
    if v & 0x0f0f_0f0f == 0x0a0a_0a0a { format!("0x{v:08x} (GREASE)") } else { format!("0x{v:08x}") }
}

/// The value of QUIC transport parameter `id` whose bytes are `hex`, read as what that
/// parameter is (RFC 9000 18.2, RFC 9368, and those a browser sends): a number with its unit,
/// the versions of `version_information`, the tags of Google's connection options, "(set)"
/// for a flag. A parameter whose bytes do not read as it should, or that is not known here,
/// is the bytes as they came.
pub fn transport_parameter_value(id: u64, hex: &str) -> String {
    let Some(bytes) = unhex(hex) else { return hex.to_string() };
    if bytes.is_empty() {
        // `disable_active_migration` and `grease_quic_bit` are there or not.
        return if matches!(id, 0x0c | 0x2ab2) { "(set)" } else { "(empty)" }.to_string();
    }
    let with = |unit: &str| varint(&bytes).map(|n| if unit.is_empty() { n.to_string() } else { format!("{n} {unit}") });
    let read = match id {
        0x01 | 0x0b => with("ms"),
        0x03..=0x07 | 0x20 => with("bytes"),
        0x08 | 0x09 | 0x0a | 0x0e => with(""),
        0xff04_de1b => with("µs"),
        // The version chosen, then those the client would speak.
        0x11 if bytes.len() % 4 == 0 => {
            let versions: Vec<String> = bytes.chunks(4).map(|v| version_word(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))).collect();
            Some(match versions.split_first() {
                Some((chosen, [])) => format!("chosen {chosen}"),
                Some((chosen, offered)) => format!("chosen {chosen}; offered {}", offered.join(", ")),
                None => String::new(),
            })
        }
        // Four letters a tag (`ORIG`).
        0x3128 if bytes.len() % 4 == 0 && bytes.iter().all(|b| b.is_ascii_graphic()) => {
            Some(bytes.chunks(4).map(|tag| String::from_utf8_lossy(tag).into_owned()).collect::<Vec<_>>().join(" "))
        }
        _ => None,
    };
    read.unwrap_or_else(|| hex.to_string())
}

/// A list of TLS numbers of a hello as a line: how many, and their names (GREASE said).
fn named_list(values: &Value, name: fn(u16) -> Option<&'static str>) -> [String; 2] {
    let names: Vec<String> = values
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_u64())
                .map(|v| {
                    let id = u16::try_from(v).unwrap_or(u16::MAX);
                    if geist_fingerprint::is_grease(id) { "GREASE".to_string() } else { name(id).map_or_else(|| format!("0x{v:04x}"), str::to_string) }
                })
                .collect()
        })
        .unwrap_or_default();
    [names.len().to_string(), names.join(", ")]
}

/// The TLS tab of a QUIC connection: what QUIC adds to a handshake, and the hello in short,
/// as a table made from its record. The text of `tls/NNNNNN.txt` is what is copied.
fn quic_tls(conn: u64, record: &Value, text: String) -> Page {
    let (quic, hello, server) = (&record["quic"], &record["client_hello"], &record["server"]);
    let said = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let or_empty = |v: &Value| v.as_str().filter(|v| !v.is_empty()).map_or_else(|| "(empty)".to_string(), str::to_string);
    // What QUIC adds first, and the parameters: a person looks for those here. The rest of
    // the hello as for TCP, after them.
    let mut quic_rows = vec![["Version".into(), quic_version(quic["version"].as_str().unwrap_or_default()), String::new()]];
    if hello.is_object() {
        quic_rows.push(["JA4".into(), said(&hello["ja4"]), "q: over QUIC (t is TCP); the hello came in the Initial's CRYPTO frames".into()]);
    }
    quic_rows.extend([
        row("Destination connection ID", or_empty(&quic["dcid"])),
        row("Source connection ID", or_empty(&quic["scid"])),
        row("Retry", if quic["retry"] == true { "yes: the client proved its address first" } else { "no" }),
    ]);
    let mut groups = vec![Group { title: "QUIC".into(), rows: quic_rows, empty: "" }];
    let mut notes = vec![format!("connection {conn}, a QUIC connection: as raw/conn/{conn:06}.json records it; all of it as text in tls/{conn:06}.txt, which Copy text copies")];
    let params = quic["transport_parameters"].as_array().map_or(&[][..], Vec::as_slice);
    // As many lines as a table has at most, and one that says how many more there are.
    let mut rows: Vec<[String; 3]> = params
        .iter()
        .take(TABLE_CAP)
        .map(|param| {
            let id = param[0].as_u64().unwrap_or(0);
            let hex = param[1].as_str().unwrap_or_default();
            let name = render::transport_parameter_name(id).unwrap_or(if id >= 27 && id % 31 == 27 { "GREASE" } else { "(no name known)" });
            [name.to_string(), transport_parameter_value(id, hex), format!("0x{id:x} · {}", if hex.is_empty() { "(empty)" } else { hex })]
        })
        .collect();
    if params.len() > TABLE_CAP {
        let more = params.len() - TABLE_CAP;
        rows.push(["…".into(), format!("{more} more"), format!("not shown: all of them are in raw/conn/{conn:06}.json, and in the text Copy text copies")]);
        notes.push(format!("showing the first {TABLE_CAP} of {} transport parameters", params.len()));
    }
    groups.push(Group { title: format!("Transport parameters ({})", params.len()), rows, empty: "None on record." });
    if hello.is_object() {
        let alpn: Vec<String> = hello["alpn"].as_array().map(|list| list.iter().filter_map(|v| v.as_str()).map(str::to_string).collect()).unwrap_or_default();
        let line = |label: &str, values: &Value, name: fn(u16) -> Option<&'static str>| {
            let [count, names] = named_list(values, name);
            [label.to_string(), count, names]
        };
        let extension_ids = Value::Array(hello["extensions"].as_array().map(|list| list.iter().map(|e| e["id"].clone()).collect()).unwrap_or_default());
        groups.push(Group {
            title: "ClientHello".into(),
            rows: vec![
                row("SNI", hello["sni"].as_str().unwrap_or("(none)")),
                row("ALPN", if alpn.is_empty() { "(none)".to_string() } else { alpn.join(", ") }),
                row("JA4_r", said(&hello["ja4_r"])),
                row("JA3 hash", said(&hello["ja3_hash"])),
                row("JA3", said(&hello["ja3"])),
                line("Cipher suites", &hello["cipher_suites"], geist_fingerprint::cipher_name),
                line("Extensions", &extension_ids, geist_fingerprint::extension_name),
                line("Groups", &hello["groups"], geist_fingerprint::group_name),
                line("Signature algorithms", &hello["signature_algorithms"], geist_fingerprint::sigalg_name),
                line("Key shares", &hello["key_shares"], geist_fingerprint::group_name),
            ],
            empty: "",
        });
    }
    let mut answered = Vec::new();
    if let Some(why) = record["handshake_failed"].as_str() {
        answered.push(row("Handshake", format!("failed: {why}")));
    }
    if server.is_object() {
        let version = server["version"].as_u64().and_then(|v| geist_fingerprint::version_name(u16::try_from(v).ok()?)).unwrap_or("(not seen)");
        let certificates = server["certificate_der"].as_array().map_or(0, Vec::len);
        answered.extend([
            ["Version".into(), version.to_string(), "the cipher suite is not on record: the QUIC stack does not say".into()],
            row("ALPN", server["alpn"].as_str().unwrap_or("(none)")),
            ["Certificates".into(), certificates.to_string(), "the leaf for the name the client gave, then the CA's own".into()],
        ]);
    }
    groups.push(Group { title: "What the proxy answered".into(), rows: answered, empty: "Nothing: the handshake did not get that far." });
    let identity = &record["identity"];
    let shown = match (identity["kind"].as_str(), identity["profile"].as_str()) {
        (Some(kind), Some(profile)) => format!("{kind}:{profile}"),
        (Some(kind), None) => kind.to_string(),
        (None, _) => "not decided".to_string(),
    };
    groups.push(Group { title: "Upstream identity".into(), rows: vec![["Identity".into(), shown, said(&identity["why"])]], empty: "" });
    Page { choices: Vec::new(), viewer: Viewer::Headers, notes, content: Content::Table(groups), copy: Some(("Copy text", text.into())), changed: None }
}

/// The tab of the frames, for an HTTP/3 exchange: the packets of its QUIC connection as
/// they passed, as the connection's log has them (the first 64 each way, then how many more).
fn quic_packets(reader: &SessionReader, raw: &RawExchange) -> Page {
    let Some(conn) = raw.conn else {
        return Page::nothing("No client connection is on record for this exchange, and so none of its packets.");
    };
    let events = match reader.connection_events(conn) {
        Ok(events) => events,
        Err(e) => return Page::nothing(format!("raw/conn/{conn:06}.events.jsonl cannot be read: {e}")),
    };
    let ours: Vec<&Value> = events.iter().filter(|event| event["kind"] == "quic" || event["kind"] == "gap").collect();
    if ours.is_empty() {
        return Page::nothing(format!("Connection {conn} has no QUIC packet on record."));
    }
    let (mut text, mut shown) = (String::new(), 0);
    for event in &ours {
        if text.len() >= VIEW_CAP {
            break;
        }
        let time = event["t"].as_str().map_or("--:--:--.---", time_of_day);
        let arrow = if event["dir"] == "in" { ">>>" } else { "<<<" };
        let length = event["length"].as_u64().unwrap_or(0);
        if event["kind"] == "gap" {
            let _ = writeln!(text, "{time}  … {} events are not in the log: {}", event["events"], event["why"].as_str().unwrap_or_default());
        } else if let Some(packet) = event["packet"].as_str() {
            let _ = writeln!(text, "{time}  {arrow}  {packet:<12} {length} bytes");
        } else {
            let _ = writeln!(text, "{time}  {arrow}  … {} more packets, {}", event["packets"].as_u64().unwrap_or(0), size_label(length));
        }
        shown += 1;
    }
    let mut notes = vec![format!("connection {conn} (QUIC): its packets as they passed, the first 64 each way, then how many more there were; >>> is from the client")];
    notes.push(match raw.stream {
        Some(stream) => format!("the HTTP/3 frames of stream {stream} are not on record: the HTTP/3 library hands a request over whole (its head and body are in Request and Response)"),
        None => "which stream this exchange was is not on record; its HTTP/3 frames are not either".to_string(),
    });
    if shown < ours.len() {
        notes.push(format!("showing the first {shown} of {} packets; all of them are in raw/conn/{conn:06}.events.jsonl", ours.len()));
    }
    let copy: Arc<str> = text.as_str().into();
    Page { choices: Vec::new(), viewer: Viewer::Headers, notes, content: Content::Text(text), copy: Some(("Copy", copy)), changed: None }
}

// ── What a page costs, and when it is out of date ───────────────────────────────────────────

/// The files of a session a tab of exchange `seq` is made from.
fn files(reader: &SessionReader, seq: u64, conn: Option<u64>) -> Vec<PathBuf> {
    let dir = reader.dir();
    let mut files = vec![dir.join(format!("raw/{seq:06}.json")), reader.request_body_path(seq), reader.response_body_path(seq), reader.ws_path(seq), reader.sent_body_path(seq), reader.delivered_body_path(seq)];
    if let Some(conn) = conn {
        files.push(dir.join(format!("raw/conn/{conn:06}.json")));
        files.push(reader.connection_events_path(conn));
    }
    files
}

/// Changes when any file a page of exchange `seq` is made from does: an exchange in
/// flight gains a response, a body grows, a WebSocket goes on. The same for as long as
/// nothing was written, however much else the session records meanwhile.
pub fn stamp(reader: &SessionReader, seq: u64, conn: Option<u64>) -> u64 {
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    for file in files(reader, seq, conn) {
        match std::fs::metadata(&file) {
            Ok(meta) => (meta.len(), meta.modified().ok()).hash(&mut hash),
            Err(_) => 0u8.hash(&mut hash),
        }
    }
    hash.finish()
}

/// How many bytes making this page means reading: what decides whether it is made on the
/// window's thread.
pub fn weight(reader: &SessionReader, seq: u64, conn: Option<u64>, tab: Tab, viewer: Viewer) -> u64 {
    let size = |path: PathBuf| std::fs::metadata(path).map_or(0, |meta| meta.len());
    match tab {
        // Either version of a body may be the one that is shown: the larger counts.
        Tab::Request if viewer.of_body() => size(reader.request_body_path(seq)).max(size(reader.sent_body_path(seq))),
        Tab::Response if viewer.of_body() => size(reader.response_body_path(seq)).max(size(reader.delivered_body_path(seq))),
        Tab::WebSocket => size(reader.ws_path(seq)),
        Tab::Http2 => conn.map_or(0, |conn| size(reader.connection_events_path(conn))),
        _ => 0,
    }
}
