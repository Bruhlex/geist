//! A request being built: what the Compose tab edits, saves and sends.
//!
//! A [`Draft`] is plain data, with nothing of the toolkit in it. It is made empty, from a
//! recorded exchange ([`Draft::from_entry`]) or from a cURL command (`curl::parse`), and
//! becomes the request the proxy is asked to send with [`Draft::to_request`]. What goes out
//! is what the draft shows: the header lines in their order and spelling, the switched-off
//! ones left out, and nothing added.
//!
//! **URL and parameters.** The URL is kept as it was typed, and the parameters are its
//! query taken apart, each piece as it stands in the URL (percent-encoding is not undone:
//! what is shown is what is sent). [`Draft::set_url`] reads the parameters out of a new
//! URL, [`Draft::set_params`] writes changed parameters back into it; a parameter that is
//! switched off is not in the URL and keeps its place in the list. Writing back touches
//! only what was changed: a parameter that was not keeps the bytes it has in the URL
//! (`?debug` stays `?debug`, raw `é` stays raw), and a change that changes nothing that is
//! sent leaves the URL alone.
//!
//! **Content-Length.** A `content-length` line that is there follows the body, in its
//! place, unless the person typed its value themselves ([`Draft::content_length_typed`]):
//! then it goes out as typed, and the proxy refuses it when it is not the body's length.
//! Where there is none, none is added here: the proxy adds what the transport needs and
//! says so on the record.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use geist_core::http1::Header;
use geist_core::replay::ComposeRequest;
use geist_core::session::RawExchange;

/// One line of a list that is sent in order: a query parameter, a header, a form field.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Field {
    /// Switched off, it stays in the list and is not sent.
    pub on: bool,
    pub name: String,
    pub value: String,
}

impl Field {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Field {
        Field { on: true, name: name.into(), value: value.into() }
    }

    fn is_blank(&self) -> bool {
        self.name.is_empty() && self.value.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Body {
    #[default]
    None,
    /// Sent as its UTF-8 bytes. JSON is text.
    Text(String),
    /// Sent as `name=value&…`, percent-encoded.
    Form(Vec<Field>),
    /// Read when the request is sent.
    File(PathBuf),
    /// A body that is not text, as it was recorded.
    Bytes(#[serde(with = "base64_bytes")] Vec<u8>),
}

mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&BASE64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        BASE64.decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// Which client the site is shown.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Identity {
    /// The client of the exchange the draft was made from ([`Draft::from_seq`]); for a draft
    /// made from nothing, what the proxy shows for a request without a client connection.
    #[default]
    AsRecorded,
    /// The client of this connection of the running session, rebuilt from its record.
    MirrorOf(u64),
    /// A built-in profile by name, e.g. `chrome_149`.
    Profile(String),
    /// No emulation.
    Plain,
    /// Chrome itself: the extension that is connected to the proxy's bridge makes the
    /// request with `fetch`, so it carries Chrome's cookies and goes out through Chrome's
    /// own TLS and HTTP stack. Chrome decides part of the head ([`Draft::chrome_limits`]).
    Chrome,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Draft {
    /// Tells drafts apart in the window and in the saved-requests file.
    pub id: u64,
    pub name: String,
    pub method: String,
    pub url: String,
    pub params: Vec<Field>,
    pub headers: Vec<Field>,
    pub body: Body,
    /// `h2` or `http/1.1`; `None` leaves the choice to the site.
    pub proto: Option<String>,
    pub identity: Identity,
    /// The recorded exchange the draft was made from.
    pub from_seq: Option<u64>,
    /// The session that exchange is in: a number alone means another exchange in every
    /// other session.
    #[serde(default)]
    pub from_session: Option<PathBuf>,
    /// The person typed the value of the `content-length` line: it is sent as typed.
    #[serde(default)]
    pub content_length_typed: bool,
}

/// Whether `bytes` can be shown and edited as text and come back as the same bytes.
pub fn is_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| !text.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')))
}

/// Where the query of `url` is: the byte ranges of what is before it, of the query itself
/// (without its `?`), and of the fragment (with its `#`).
fn parts(url: &str) -> (&str, Option<&str>, &str) {
    let (rest, fragment) = match url.find('#') {
        Some(at) => url.split_at(at),
        None => (url, ""),
    };
    match rest.split_once('?') {
        Some((base, query)) => (base, Some(query), fragment),
        None => (rest, None, fragment),
    }
}

/// What cannot stand in a query as it is, percent-encoded; everything else, a `%` and a
/// `+` among it, is left as typed.
fn encode_piece(text: &str, name: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'&' | b'#' | b' ' | 0..=0x1f | 0x7f..=0xff => out.push_str(&format!("%{byte:02X}")),
            b'=' if name => out.push_str("%3D"),
            _ => out.push(byte as char),
        }
    }
    out
}

/// The query of `url` taken apart, every piece as it stands there.
pub fn query_fields(url: &str) -> Vec<Field> {
    let Some(query) = parts(url).1 else { return Vec::new() };
    query.split('&').filter(|piece| !piece.is_empty()).map(|piece| {
        let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
        Field::new(name, value)
    }).collect()
}

/// The pieces of `url`'s query as they stand between its `&`s, the empty ones left out:
/// what [`query_fields`] reads the parameters from, one piece each.
fn query_pieces(url: &str) -> Vec<&str> {
    parts(url).1.map_or_else(Vec::new, |query| query.split('&').filter(|piece| !piece.is_empty()).collect())
}

/// The pieces of a query that says `fields` (those that are switched on, in order), each
/// taken from `url` as it stands there when `url` has it: a parameter nobody touched keeps
/// its bytes, be it `debug` without an `=`, a lone `=`, or characters that would be
/// percent-encoded if they were written anew. Only what `url` does not have is written
/// anew, as `name=value`, encoded as far as a query needs it.
fn pieces_for(url: &str, fields: &[Field]) -> Vec<String> {
    let there = query_pieces(url);
    let said: Vec<(&str, &str)> = there.iter().map(|piece| piece.split_once('=').unwrap_or((piece, ""))).collect();
    let mut taken = vec![false; there.len()];
    // Where the last piece was taken from: two that say the same are told apart by order.
    let mut after = 0;
    let mut out = Vec::new();
    for field in fields.iter().filter(|f| f.on) {
        let says = |at: &usize| !taken[*at] && said[*at] == (field.name.as_str(), field.value.as_str());
        let found = (after..there.len()).find(says).or_else(|| (0..after.min(there.len())).find(says));
        match found {
            Some(at) => {
                taken[at] = true;
                after = at + 1;
                out.push(there[at].to_string());
            }
            // A row nothing was typed into yet is not a parameter.
            None if field.is_blank() => {}
            None => out.push(format!("{}={}", encode_piece(&field.name, true), encode_piece(&field.value, false))),
        }
    }
    out
}

/// `url` with `fields` as its query: those that are switched on, in order. A parameter
/// `url` has already is written as it stands there ([`pieces_for`]); when the query would
/// say what it says now, `url` comes back untouched, down to an `&` too many.
pub fn with_query(url: &str, fields: &[Field]) -> String {
    let query = pieces_for(url, fields);
    if query == query_pieces(url) {
        return url.to_string();
    }
    let (base, _, fragment) = parts(url);
    if query.is_empty() { format!("{base}{fragment}") } else { format!("{base}?{}{fragment}", query.join("&")) }
}

/// A form body: the fields that are switched on, `application/x-www-form-urlencoded`.
pub fn form_encode(fields: &[Field]) -> String {
    let piece = |text: &str| {
        let mut out = String::new();
        for byte in text.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => out.push(byte as char),
                b' ' => out.push('+'),
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
        out
    };
    fields.iter().filter(|f| f.on && !f.is_blank()).map(|f| format!("{}={}", piece(&f.name), piece(&f.value))).collect::<Vec<_>>().join("&")
}

/// A form body taken apart, decoded.
pub fn form_decode(text: &str) -> Vec<Field> {
    let decode = |piece: &str| {
        let bytes = piece.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            match (bytes[at], bytes.get(at + 1).copied().and_then(hex), bytes.get(at + 2).copied().and_then(hex)) {
                (b'%', Some(high), Some(low)) => {
                    out.push(high * 16 + low);
                    at += 2;
                }
                (b'+', ..) => out.push(b' '),
                (byte, ..) => out.push(byte),
            }
            at += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    text.trim_end_matches(['\r', '\n']).split('&').filter(|piece| !piece.is_empty()).map(|piece| {
        let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
        Field::new(decode(name), decode(value))
    }).collect()
}

/// The host and path of a URL, for a name: `shop.example.com/api/cart`.
pub fn short_url(url: &str) -> String {
    let (base, ..) = parts(url);
    base.split_once("://").map_or(base, |(_, rest)| rest).trim_end_matches('/').to_string()
}

impl Draft {
    /// An empty draft: a GET to nowhere yet.
    pub fn new(id: u64) -> Draft {
        Draft { id, method: "GET".into(), ..Draft::default() }
    }

    /// What the draft is called where it has no name of its own.
    pub fn title(&self) -> String {
        if !self.name.trim().is_empty() {
            return self.name.clone();
        }
        match short_url(&self.url) {
            url if url.is_empty() => "New request".to_string(),
            url => url,
        }
    }

    /// The request of a recorded exchange as a draft: method, URL, every header line in the
    /// recorded order and spelling, the body as text when it is text. The pseudo-headers of
    /// an HTTP/2 request are not lines of the draft: method and URL say the same, and are
    /// what the proxy makes them from again.
    pub fn from_entry(raw: &RawExchange, body: &[u8]) -> Draft {
        let headers = raw.req_headers.iter().filter(|h| !h.name.starts_with(':'))
            .map(|h| Field::new(h.name.as_str(), String::from_utf8_lossy(&h.value)))
            .collect();
        let proto = match raw.proto.as_str() {
            "HTTP/2.0" | "HTTP/2" => Some("h2"),
            proto if proto.starts_with("HTTP/1.") => Some("http/1.1"),
            _ => None,
        };
        let body = match body {
            [] => Body::None,
            text if is_text(text) => Body::Text(String::from_utf8_lossy(text).into_owned()),
            bytes => Body::Bytes(bytes.to_vec()),
        };
        Draft {
            id: 0,
            name: short_url(&raw.url),
            method: raw.method.clone(),
            url: raw.url.clone(),
            params: query_fields(&raw.url),
            headers,
            body,
            proto: proto.map(str::to_string),
            identity: Identity::AsRecorded,
            from_seq: Some(raw.seq),
            from_session: None,
            content_length_typed: false,
        }
    }

    /// The first header of this name that is switched on.
    pub fn header(&self, name: &str) -> Option<&Field> {
        self.headers.iter().find(|h| h.on && h.name.eq_ignore_ascii_case(name))
    }

    /// The body as it is sent.
    pub fn body_bytes(&self) -> Result<Vec<u8>, String> {
        Ok(match &self.body {
            Body::None => Vec::new(),
            Body::Text(text) => text.as_bytes().to_vec(),
            Body::Form(fields) => form_encode(fields).into_bytes(),
            Body::File(path) if path.as_os_str().is_empty() => return Err("the body is a file, and no file is chosen".into()),
            Body::File(path) => std::fs::read(path).map_err(|e| format!("the body's file {} cannot be read: {e}", path.display()))?,
            Body::Bytes(bytes) => bytes.clone(),
        })
    }

    /// The request the proxy is asked to send: the parameters written back into the URL in
    /// order, switched-off fields left out, `content-length` set from the body unless it
    /// was typed, and nothing else added or reordered.
    pub fn to_request(&self) -> Result<ComposeRequest, String> {
        let method = self.method.trim();
        if method.is_empty() {
            return Err("the request has no method: say GET, POST or another".into());
        }
        let url = self.url.trim();
        if url.is_empty() {
            return Err("the request has no URL yet".into());
        }
        // The URL is sent as it was typed whenever it says what the parameters say; only a
        // draft whose two halves have come apart is put together again from the list, and
        // then too every parameter the URL has keeps the bytes it has there.
        let url = with_query(url, &self.params);
        let body = self.body_bytes()?;
        let mut headers = lines(&self.headers)?;
        if !self.content_length_typed {
            for line in headers.iter_mut().filter(|h| h.name.eq_ignore_ascii_case("content-length")) {
                line.value = body.len().to_string().into_bytes();
            }
        }
        Ok(ComposeRequest { method: method.to_string(), url, headers, body, proto: self.proto.clone() })
    }

    /// A new URL, as typed: the parameters are read out of it. Those that are switched off
    /// are not in it, and stay where they were in the list.
    pub fn set_url(&mut self, url: &str) {
        let mut params = query_fields(url);
        for (at, off) in self.params.iter().enumerate().filter(|(_, p)| !p.on) {
            params.insert(at.min(params.len()), off.clone());
        }
        self.url = url.to_string();
        self.params = params;
    }

    /// Changed parameters: the URL's query is written again from them.
    pub fn set_params(&mut self, params: Vec<Field>) {
        self.url = with_query(&self.url, &params);
        self.params = params;
    }

    /// Puts `https://` before a URL that names no scheme (`http://` for this machine), as
    /// a browser's address bar does. True when the URL changed.
    pub fn assume_scheme(&mut self) -> bool {
        let url = self.url.trim();
        if url.is_empty() || url.contains("://") {
            return false;
        }
        let host = url.split(['/', '?', '#']).next().unwrap_or_default();
        let local = host.starts_with("localhost") || host.starts_with("127.") || host.starts_with("[::1]");
        let url = format!("{}://{url}", if local { "http" } else { "https" });
        self.set_url(&url);
        true
    }

    /// What the control socket's `compose` is told beside the request: its `identity`, the
    /// exchange to go out as (`from`), and what the person should know when the draft's own
    /// exchange cannot be used. `running` is the session of the proxy that will send it.
    pub fn wire_identity(&self, running: &Path) -> (Option<String>, Option<u64>, Option<String>) {
        match (&self.identity, self.from_seq) {
            (Identity::AsRecorded, Some(seq)) if self.from_session.as_deref() == Some(running) => (None, Some(seq), None),
            (Identity::AsRecorded, Some(seq)) => (
                None,
                None,
                Some(format!("exchange {seq}, which this request was made from, is in another session: it was sent as the proxy sends a request without a client, not as that exchange's client")),
            ),
            (Identity::AsRecorded, None) => (None, None, None),
            (Identity::MirrorOf(conn), _) => (Some(format!("mirror:{conn}")), None, None),
            (Identity::Profile(name), _) => (Some(format!("profile:{}", name.trim())), None, None),
            (Identity::Plain, _) => (Some("plain".into()), None, None),
            // Not the proxy's to send at all: the bridge hands it to the extension.
            (Identity::Chrome, _) => (None, None, None),
        }
    }

    /// What Chrome will not send as this draft has it, a line for each thing, to be read
    /// before sending: the headers Chrome decides itself, those a rule of the extension
    /// sets because `fetch` refuses them, the HTTP version, and (always, as the last
    /// line) the order and spelling of the head.
    pub fn chrome_limits(&self) -> Vec<String> {
        let headers: Vec<(String, String)> = self.headers.iter().filter(|f| f.on && !f.is_blank()).map(|f| (f.name.clone(), f.value.clone())).collect();
        geist_core::bridge::chrome_limits(&headers, self.proto.as_deref())
    }

    /// How many of those lines are about what this draft asks for: zero for a request
    /// Chrome sends just as it stands (but for what no request can choose).
    pub fn chrome_losses(&self) -> usize {
        self.chrome_limits().len().saturating_sub(1)
    }

    /// Puts the cookies Chrome would send into the draft's `Cookie` line: in the place and
    /// spelling of the one that is there (switched on, and a second one taken out), else as
    /// a new last line. With no cookies, the line is taken out: an empty one is not sent.
    pub fn set_cookie_header(&mut self, header: &str) {
        let is_cookie = |f: &Field| f.name.eq_ignore_ascii_case("cookie");
        let first = self.headers.iter().position(is_cookie);
        let mut at = 0;
        self.headers.retain(|f| {
            at += 1;
            !is_cookie(f) || (Some(at - 1) == first && !header.is_empty())
        });
        match first.filter(|_| !header.is_empty()) {
            Some(first) => (self.headers[first].on, self.headers[first].value) = (true, header.to_string()),
            None if !header.is_empty() => self.headers.push(Field::new("Cookie", header)),
            None => {}
        }
    }
}

/// The header lines of a request, for [`Draft::to_request`].
pub(crate) fn lines(fields: &[Field]) -> Result<Vec<Header>, String> {
    let mut out = Vec::new();
    for field in fields.iter().filter(|f| f.on && !f.is_blank()) {
        if field.name.trim().is_empty() {
            return Err(format!("a header has the value {:?} and no name", field.value));
        }
        out.push(Header::new(&field.name, field.value.as_bytes()));
    }
    Ok(out)
}
