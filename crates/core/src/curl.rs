//! A cURL command for a request: what the window's "Copy as cURL" copies (and Compose's,
//! for a draft) and what `geist export curl` prints. One renderer for all of them.
//!
//! [`render`] writes a command that sends what the request is: its header lines in their
//! order and spelling, a `content-length` line left to curl, the pseudo-headers of an
//! HTTP/2 or HTTP/3 request left out (the method and URL say what they say). A body that is
//! not text is not written into the command (a zero byte cannot be passed on a command line
//! by any shell): curl reads it from a file, and [`Rendered::note`] says which file is
//! meant. A URL with `[`, `]`, `{` or `}` in it gets `--globoff`, or curl would read ranges
//! and lists of its own into it.

use std::path::{Path, PathBuf};

use crate::session::{RawExchange, SessionReader};

/// What stands in a command for the file of a body that cannot be written into it.
pub const BODY_FILE: &str = "BODY_FILE";

/// A cURL command, and what is to be known about it when it does not hold everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub command: String,
    /// Said beside the command, not in it: a shell a command is pasted into may not take
    /// a comment.
    pub note: Option<String>,
}

/// The body of a request, as a command can carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurlBody {
    None,
    /// Sent as its UTF-8 bytes (a form already encoded, JSON).
    Text(String),
    /// A file curl reads (`--data-binary @file`).
    File(PathBuf),
    /// Bytes that are not text, of this length: read by curl from a file.
    Bytes(usize),
}

/// A request as a command is written for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlRequest {
    pub method: String,
    pub url: String,
    /// `h2` or `http/1.1`; `None` leaves it to curl.
    pub proto: Option<String>,
    /// The lines to send, in order: names and values as they are written.
    pub headers: Vec<(String, String)>,
    pub body: CurlBody,
}

/// Whether `bytes` can be shown and edited as text and come back as the same bytes.
pub fn is_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| !text.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')))
}

/// One word for a shell, in single quotes.
pub fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The request of a recorded exchange, with its body (`body`, the bytes of
/// `raw/NNNNNN.req`): method, URL, every header line in the recorded order and spelling but
/// the pseudo-headers, the version it was spoken in.
pub fn of_record(raw: &RawExchange, body: &[u8]) -> CurlRequest {
    let headers = raw
        .req_headers
        .iter()
        .filter(|h| !h.name.starts_with(':'))
        .map(|h| (h.name.clone(), String::from_utf8_lossy(&h.value).into_owned()))
        .filter(|(name, value)| !(name.is_empty() && value.is_empty()))
        .collect();
    let proto = match raw.proto.as_str() {
        "HTTP/2.0" | "HTTP/2" => Some("h2"),
        proto if proto.starts_with("HTTP/1.") => Some("http/1.1"),
        _ => None,
    };
    let body = match body {
        [] => CurlBody::None,
        text if is_text(text) => CurlBody::Text(String::from_utf8_lossy(text).into_owned()),
        bytes => CurlBody::Bytes(bytes.len()),
    };
    CurlRequest { method: raw.method.clone(), url: raw.url.trim().to_string(), proto: proto.map(str::to_string), headers, body }
}

/// The command for `request`. A body that is not text (or has a NUL byte in it, which no
/// argument of a command can hold) is read by curl from a file: `body_file` when the caller
/// knows a file that holds exactly these bytes (the recorded body of an exchange), else the
/// placeholder [`BODY_FILE`]. Either way the note says which file is meant.
pub fn render(request: &CurlRequest, body_file: Option<&Path>) -> Rendered {
    let url = request.url.as_str();
    let mut note = None;
    let mut from_file = |bytes: usize| {
        Some(match body_file {
            Some(file) => {
                note = Some(format!("The body ({bytes} bytes) is not text and cannot be written into a command: the command reads it from {}.", file.display()));
                format!("--data-binary {}", quoted(&format!("@{}", file.display())))
            }
            None => {
                note = Some(format!("The body ({bytes} bytes) is not text and cannot be written into a command: save it to a file and put that file's path in place of {BODY_FILE}."));
                format!("--data-binary @{BODY_FILE}")
            }
        })
    };
    let body = match &request.body {
        CurlBody::None => None,
        CurlBody::Text(text) if text.contains('\0') => from_file(text.len()),
        CurlBody::Text(text) => Some(format!("--data-raw {}", quoted(text))),
        CurlBody::File(path) => Some(format!("--data-binary {}", quoted(&format!("@{}", path.display())))),
        CurlBody::Bytes(len) => from_file(*len),
    };
    let method = request.method.trim();
    let mut parts = vec![match method {
        "GET" if body.is_none() => format!("curl {}", quoted(url)),
        "HEAD" => format!("curl -I {}", quoted(url)),
        method => format!("curl -X {} {}", quoted(method), quoted(url)),
    }];
    // curl takes `[1-3]` and `{a,b}` in a URL for ranges and lists of its own.
    if url.contains(['[', ']', '{', '}']) {
        parts.push("--globoff".into());
    }
    match request.proto.as_deref() {
        Some("h2") => parts.push("--http2".into()),
        Some("http/1.1") => parts.push("--http1.1".into()),
        _ => {}
    }
    let sent = || request.headers.iter().filter(|(name, _)| !name.trim().is_empty());
    // curl counts the body itself.
    for (name, value) in sent().filter(|(name, _)| !name.eq_ignore_ascii_case("content-length")) {
        parts.push(format!("-H {}", quoted(&if value.is_empty() { format!("{name};") } else { format!("{name}: {value}") })));
    }
    if body.is_some() && !sent().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
        // Or curl would say it is a form.
        parts.push("-H 'Content-Type:'".into());
    }
    parts.extend(body);
    Rendered { command: parts.join(" \\\n  "), note }
}

/// The command for exchange `seq` of a session, as it was recorded: what "Copy as cURL"
/// copies and `geist export curl` prints. A body that is not text is read from the
/// session's own file of it.
pub fn export(reader: &SessionReader, seq: u64) -> Result<Rendered, String> {
    let raw = reader.raw(seq).map_err(|e| format!("exchange {seq} has no request on record ({e})"))?;
    let file = reader.request_body_path(seq);
    // Read as a file only when it is one (a session may come from anywhere: a FIFO there
    // would block); none is an empty body.
    let body = match crate::files::read_regular(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        read => read.map_err(|e| format!("the request body of exchange {seq} cannot be read: {e}"))?,
    };
    Ok(render(&of_record(&raw, &body), Some(&file)))
}
