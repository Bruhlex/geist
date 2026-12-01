//! The readable layer of a session: one exchange as text, in the format of the engine's
//! inspector (`internal/devtools/recorder_on.go`), so an agent reads a proxy session the
//! way it reads an engine run.
//!
//! Nothing here is read back by the program. The lossless layer is `raw/`; this one may
//! cut, decode and indent, and says so where it does.

use std::fmt::Write as _;
use std::io::Read;

use time::OffsetDateTime;

use crate::http1::{Header, header};

/// How much of a text body the `.txt` shows before pointing at the raw file.
pub(crate) const TEXT_CAP: usize = 256_000;

/// How much of a raw body file is read to render it: enough to show [`TEXT_CAP`] bytes of
/// text even when it has to be decoded first.
pub(crate) const BODY_PREFIX: usize = TEXT_CAP + 64 * 1024;

/// A body as the renderer sees it: the start of the raw file, its full size, and its name.
pub(crate) struct Body<'a> {
    pub prefix: &'a [u8],
    pub size: u64,
    /// Relative to the session directory, e.g. `raw/000001.res`.
    pub file: &'a str,
}

pub(crate) struct ResponseView<'a> {
    pub status: u16,
    pub headers: &'a [Header],
    pub body: Body<'a>,
    /// Fields after the body.
    pub trailers: &'a [Header],
}

pub(crate) struct ExchangeView<'a> {
    pub seq: u64,
    pub client: &'a str,
    pub host: &'a str,
    pub upstream: &'a str,
    pub proto: &'a str,
    pub start: OffsetDateTime,
    pub headers_at: Option<OffsetDateTime>,
    /// `None` when no end was recorded.
    pub end: Option<OffsetDateTime>,
    pub notes: &'a [String],
    /// The client connection (`tls/NNNNNN.txt`) and, on HTTP/2 and HTTP/3, the stream.
    pub conn: Option<u64>,
    pub stream: Option<u64>,
    pub identity: Option<&'a str>,
    pub timings: crate::session::Timings,
    pub incomplete: bool,
    /// The exchange has no end on record: it is still in flight, or the proxy died first.
    pub unfinished: bool,
    pub method: &'a str,
    pub url: &'a str,
    pub req_headers: &'a [Header],
    pub req_headers_normalised: bool,
    /// HTTP/1: the request head's bytes as received, and the name of the file they are in
    /// (`raw/NNNNNN.reqhead`). The header lines are then shown from these bytes.
    pub req_head: Option<(&'a [u8], &'a str)>,
    pub req_body: Body<'a>,
    /// Fields the client sent after its body. This stage does not send them on.
    pub req_trailers: &'a [Header],
    pub response: Option<ResponseView<'a>>,
    pub error: Option<&'a str>,
}

/// `2006-01-02T15:04:05.000Z07:00`: the index's time.
pub(crate) fn index_time(t: OffsetDateTime) -> String {
    let mut s = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    );
    let offset = t.offset();
    if offset.is_utc() {
        s.push('Z');
    } else {
        let sign = if offset.is_negative() { '-' } else { '+' };
        let _ = write!(s, "{sign}{:02}:{:02}", offset.whole_hours().abs(), offset.minutes_past_hour().abs());
    }
    s
}

/// `15:04:05.000`: the time of day in a detail file.
pub(crate) fn stamp(t: OffsetDateTime) -> String {
    format!("{:02}:{:02}:{:02}.{:03}", t.hour(), t.minute(), t.second(), t.millisecond())
}

pub(crate) fn millis(from: OffsetDateTime, to: OffsetDateTime) -> u64 {
    u64::try_from((to - from).whole_milliseconds()).unwrap_or(0)
}

/// Keeps a value that carries line breaks on its line.
fn one_line(s: &str) -> String {
    s.replace('\r', "\\r").replace('\n', "\\n")
}

/// One line of a head as its bytes have it, with what would not stay on the line or is
/// not text made visible: control characters as `\xNN`, bytes that are not UTF-8 as U+FFFD.
fn head_line(line: &[u8]) -> String {
    let mut out = String::with_capacity(line.len());
    for c in String::from_utf8_lossy(line).chars() {
        match c {
            '\t' => out.push(c),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// The header lines of a request from the bytes of its head: spacing as sent. The request
/// line is left out when it is the one the line above the headers already tells (a head
/// the proxy refused has none that could be told, and is shown from its first line).
fn write_raw_head(out: &mut String, raw: &[u8], method: &str) {
    let lines = crate::http1::head_lines(raw);
    let request_line = lines.first().is_some_and(|first| {
        first.len() > method.len() && first.starts_with(method.as_bytes()) && first[method.len()] == b' '
    });
    for line in lines.iter().skip(usize::from(request_line)) {
        let _ = writeln!(out, "{}", head_line(line));
    }
}

/// The lines of a request head from its bytes as received (`raw/NNNNNN.reqhead`), the
/// request line among them: spacing and casing as sent, what would not stay on a line or
/// is not text made visible.
pub fn head_text(raw: &[u8]) -> String {
    let mut out = String::new();
    for line in crate::http1::head_lines(raw) {
        let _ = writeln!(out, "{}", head_line(line));
    }
    out
}

/// Header fields as lines, `name: value`, in the order and casing they are recorded in.
pub fn headers_text(headers: &[Header]) -> String {
    let mut out = String::new();
    write_headers(&mut out, headers);
    out
}

pub(crate) fn write_headers(out: &mut String, headers: &[Header]) {
    for h in headers {
        let _ = writeln!(out, "{}: {}", one_line(&h.name), one_line(&String::from_utf8_lossy(&h.value)));
    }
}

fn is_text(p: &[u8]) -> bool {
    std::str::from_utf8(p).is_ok() && !p.contains(&0)
}

/// A cut can land inside a character; that alone does not make a body binary.
fn trim_partial_char(p: &[u8]) -> &[u8] {
    match std::str::from_utf8(p) {
        Err(e) if e.error_len().is_none() => &p[..e.valid_up_to()],
        _ => p,
    }
}

/// `json` indented by two spaces, or `None` when it is not valid JSON. Like Go's
/// `json.Indent`, this moves white space only: numbers and strings stay as they were sent.
pub fn indent_json(json: &[u8]) -> Option<String> {
    serde_json::from_slice::<serde::de::IgnoredAny>(json).ok()?;
    let src = std::str::from_utf8(json).ok()?;
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() * 2);
    let mut depth = 0usize;
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i;
                i += 1;
                while bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                out.push_str(&src[start..=i]);
            }
            b' ' | b'\t' | b'\r' | b'\n' => {}
            open @ (b'{' | b'[') => {
                out.push(open as char);
                let next = bytes[i + 1..].iter().position(|b| !b.is_ascii_whitespace()).map(|p| p + i + 1);
                match next {
                    Some(at) if matches!(bytes[at], b'}' | b']') => {
                        out.push(bytes[at] as char);
                        i = at;
                    }
                    _ => {
                        depth += 1;
                        newline(&mut out, depth);
                    }
                }
            }
            close @ (b'}' | b']') => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(close as char);
            }
            b',' => {
                out.push(',');
                newline(&mut out, depth);
            }
            b':' => out.push_str(": "),
            _ => {
                // A number or a literal: copied up to the next piece of structure.
                let start = i;
                while i + 1 < bytes.len() && !matches!(bytes[i + 1], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    i += 1;
                }
                out.push_str(&src[start..=i]);
            }
        }
        i += 1;
    }
    Some(out)
}

/// The content coding this can undo, by its canonical name.
fn coding_name(content_encoding: &[u8]) -> Option<&'static str> {
    match content_encoding.trim_ascii().to_ascii_lowercase().as_slice() {
        b"gzip" | b"x-gzip" => Some("gzip"),
        b"deflate" => Some("deflate"),
        b"br" => Some("br"),
        b"zstd" => Some("zstd"),
        _ => None,
    }
}

/// Up to `limit` bytes of `input` decoded, or `None` when it does not decode. Never more:
/// a small body that inflates to gigabytes costs `limit` bytes here.
fn decode(coding: &str, input: &[u8], limit: usize) -> Option<Vec<u8>> {
    fn take(r: impl Read, limit: usize) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        r.take(limit as u64).read_to_end(&mut out).ok()?;
        Some(out)
    }
    match coding {
        "gzip" => take(flate2::read::MultiGzDecoder::new(input), limit),
        // "deflate" is zlib by the RFC and raw deflate by some servers.
        "deflate" => take(flate2::read::ZlibDecoder::new(input), limit)
            .or_else(|| take(flate2::read::DeflateDecoder::new(input), limit)),
        "br" => take(brotli::Decompressor::new(input, 4096), limit),
        "zstd" => take(zstd::stream::read::Decoder::new(input).ok()?, limit),
        _ => None,
    }
}

/// What became of a body with a `content-encoding`: the coding by its canonical name, and
/// up to `limit` bytes of the body with the coding undone, or `None` when it did not decode.
/// `None` altogether for a coding this cannot undo (and for none).
pub fn decode_body(content_encoding: Option<&[u8]>, input: &[u8], limit: usize) -> Option<(&'static str, Option<Vec<u8>>)> {
    let coding = content_encoding.and_then(coding_name)?;
    Some((coding, decode(coding, input, limit)))
}

fn write_text(out: &mut String, text: &[u8], whole: bool) {
    // `text` passed is_text: it is UTF-8.
    let text = std::str::from_utf8(text).unwrap_or_default();
    match if whole { indent_json(text.as_bytes()) } else { None } {
        Some(pretty) => out.push_str(&pretty),
        None => out.push_str(text),
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
}

/// Writes a body after its headers: nothing when it is empty; otherwise a blank line, then
/// text as it is (decoded when a content coding says so and that works, JSON indented, cut
/// at [`TEXT_CAP`]), or a pointer to the raw file when it is not text.
pub(crate) fn write_body(out: &mut String, body: &Body<'_>, content_encoding: Option<&[u8]>) {
    if body.size == 0 {
        return;
    }
    out.push('\n');
    let (size, file) = (body.size, body.file);

    let coding = content_encoding.and_then(coding_name);
    if let Some(coding) = coding
        && let Some(decoded) = decode(coding, body.prefix, TEXT_CAP + 1)
    {
        let cut = decoded.len() > TEXT_CAP;
        let shown = if cut { trim_partial_char(&decoded[..TEXT_CAP]) } else { &decoded[..] };
        if !is_text(shown) {
            let _ = writeln!(out, "[binary, {size} bytes ({coding}), see {file}]");
            return;
        }
        let _ = writeln!(out, "[decoded from {coding}; the bytes as sent are in {file}]");
        write_text(out, shown, !cut);
        if cut {
            let _ = writeln!(
                out,
                "… more after the first {} decoded bytes; the whole body as sent ({size} bytes, {coding}) is in {file}",
                shown.len()
            );
        }
        return;
    }

    let cut = size > TEXT_CAP as u64;
    let shown = if cut { trim_partial_char(&body.prefix[..body.prefix.len().min(TEXT_CAP)]) } else { body.prefix };
    if !is_text(shown) {
        let _ = writeln!(out, "[binary, {size} bytes, see {file}]");
        return;
    }
    write_text(out, shown, !cut);
    if cut {
        let _ = writeln!(out, "… {} more bytes in {file}", size - shown.len() as u64);
    }
}

/// A body a rule changed, after the head it belongs to. One that was made empty is said
/// to be: nothing after a head would read as "the same as above".
fn write_changed_body(out: &mut String, body: &Body<'_>, content_encoding: Option<&[u8]>) {
    if body.size == 0 {
        out.push_str("\n[the body was made empty]\n");
        return;
    }
    write_body(out, body, content_encoding);
}

/// What the rules made of an exchange: which of them touched it, and the two heads where
/// they differ from what the client sent and the site answered.
#[derive(Default)]
pub(crate) struct Changed<'a> {
    pub rules: &'a [String],
    pub sent: Option<&'a crate::session::SentHead>,
    pub delivered: Option<&'a crate::session::DeliveredHead>,
    /// The bodies a rule changed, as they left and as they were delivered.
    pub sent_body: Option<Body<'a>>,
    pub delivered_body: Option<Body<'a>>,
}

/// One exchange, written the way one would read it.
// Only the tests still write an exchange no rule could have touched.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn exchange_text(x: &ExchangeView<'_>) -> String {
    exchange_text_changed(&Changed::default(), x)
}

/// [`exchange_text`] with what the rules changed: a line naming them, the request as it was
/// sent after the request as the client sent it, the response head as it was delivered
/// after the response as the site sent it.
pub(crate) fn exchange_text_changed(changed: &Changed<'_>, x: &ExchangeView<'_>) -> String {
    let mut b = String::new();
    let _ = write!(
        b,
        "#{}  client {}  host {}  role proxy  upstream {}",
        x.seq,
        one_line(x.client),
        one_line(x.host),
        one_line(x.upstream)
    );
    if !x.proto.is_empty() {
        let _ = write!(b, "  {}", one_line(x.proto));
    }
    match x.end {
        Some(end) => {
            let _ = write!(b, "\n{}  →  {}  ({} ms, ", stamp(x.start), stamp(end), millis(x.start, end));
        }
        // No arrow to a time nobody wrote down.
        None => {
            let _ = write!(b, "\n{}  (no end recorded, ", stamp(x.start));
        }
    }
    match x.headers_at {
        Some(at) => {
            let _ = writeln!(b, "headers after {} ms)", millis(x.start, at));
        }
        None => b.push_str("no response head)\n"),
    }
    if let Some(conn) = x.conn {
        let _ = write!(b, "conn {conn}");
        if let Some(stream) = x.stream {
            let _ = write!(b, "  stream {stream}");
        }
        if let Some(identity) = x.identity {
            let _ = write!(b, "  identity {}", one_line(identity));
        }
        let _ = writeln!(b, "  (tls/{conn:06}.txt)");
    }
    if !x.timings.is_empty() {
        // Only what is known: a phase that was not reached or is not reported has no number.
        let t = &x.timings;
        let known: Vec<String> = [("blocked", t.blocked), ("dns", t.dns), ("connect", t.connect), ("tls", t.tls), ("send", t.send), ("wait", t.wait), ("receive", t.receive)]
            .iter()
            .filter_map(|(name, ms)| ms.map(|ms| format!("{name} {ms:.1} ms")))
            .collect();
        let _ = writeln!(b, "timings: {}", known.join(", "));
    }
    if !changed.rules.is_empty() {
        let _ = writeln!(b, "rules: {}", one_line(&changed.rules.join(", ")));
    }
    for note in x.notes {
        let _ = writeln!(b, "note: {}", one_line(note));
    }
    if x.unfinished {
        b.push_str(
            "unfinished: no end of this exchange was recorded (it was still in flight when this was read, or the proxy \
             died before it ended); below is what had reached the disk\n",
        );
    } else if x.incomplete {
        b.push_str("incomplete: the exchange ended before it was delivered in full\n");
    }

    if x.req_headers_normalised {
        b.push_str("\n>>> REQUEST (as the client sent it; header order normalised by the HTTP/2 server)\n");
    } else if let Some((_, file)) = x.req_head {
        // Method and URL below are the proxy's reading; the lines after them are the bytes.
        let _ = write!(b, "\n>>> REQUEST (header lines as the client sent them; the head byte for byte is in {file})\n");
    } else {
        b.push_str("\n>>> REQUEST (as the client sent it)\n");
    }
    let _ = writeln!(b, "{} {}", one_line(x.method), one_line(x.url));
    match x.req_head {
        Some((raw, _)) => write_raw_head(&mut b, raw, x.method),
        None => write_headers(&mut b, x.req_headers),
    }
    write_body(&mut b, &x.req_body, header(x.req_headers, "content-encoding"));
    if !x.req_trailers.is_empty() {
        b.push_str("\n>>> REQUEST TRAILERS (not sent on to the site)\n");
        write_headers(&mut b, x.req_trailers);
    }
    if let Some(sent) = changed.sent {
        match &changed.sent_body {
            Some(_) => b.push_str("\n>>> REQUEST AS SENT (changed by the rules: what the upstream client was given, head and body)\n"),
            None => b.push_str("\n>>> REQUEST AS SENT (changed by the rules: what the upstream client was given; the body is the client's)\n"),
        }
        let _ = writeln!(b, "{} {}", one_line(&sent.method), one_line(&sent.url));
        write_headers(&mut b, &sent.headers);
        if let Some(body) = &changed.sent_body {
            write_changed_body(&mut b, body, header(&sent.headers, "content-encoding"));
        }
    }

    if let Some(res) = &x.response {
        let _ = write!(b, "\n<<< RESPONSE (header names and order as the upstream client returned them)\n{}\n", res.status);
        write_headers(&mut b, res.headers);
        write_body(&mut b, &res.body, header(res.headers, "content-encoding"));
        if !res.trailers.is_empty() {
            b.push_str("\n<<< RESPONSE TRAILERS\n");
            write_headers(&mut b, res.trailers);
        }
        if let Some(delivered) = changed.delivered {
            match &changed.delivered_body {
                Some(_) => {
                    let _ = write!(b, "\n<<< RESPONSE AS DELIVERED (changed by the rules: what the client got, head and body)\n{}\n", delivered.status);
                }
                None => {
                    let _ = write!(b, "\n<<< RESPONSE AS DELIVERED (changed by the rules: the head the client got; the body is the site's)\n{}\n", delivered.status);
                }
            }
            write_headers(&mut b, &delivered.headers);
            if let Some(body) = &changed.delivered_body {
                write_changed_body(&mut b, body, header(&delivered.headers, "content-encoding"));
            }
        }
    }
    if let Some(err) = x.error {
        let _ = write!(b, "\n<<< ERROR\n{err}\n");
    }
    b
}

/// How much of one WebSocket message the list shows.
pub(crate) const WS_MESSAGE_SHOWN: usize = 4096;

/// The WebSocket messages of an exchange as a list: a line per message (when its first
/// frame had passed, `>>>` from the client or `<<<` from the site, its number, what it is,
/// its payload's size on the wire), and under it the payload on one line: text as it is
/// (inflated where it was compressed, line breaks as `\n`, the first [`WS_MESSAGE_SHOWN`]
/// bytes), anything else as the hex of its first bytes. With `cap`, the list stops once
/// it is that long; `more` says that further frames follow those the messages were made of.
pub(crate) fn websocket_text(messages: &[crate::ws::Message], file: &str, cap: Option<usize>, more: bool) -> String {
    let mut b = format!("=== WEBSOCKET (the frames as they passed are in {file})\n");
    let mut shown = 0;
    for m in messages {
        if cap.is_some_and(|cap| b.len() >= cap) {
            break;
        }
        shown += 1;
        let _ = write!(
            b,
            "{}  {} #{}  {}  ",
            m.time.get(11..23).unwrap_or("--:--:--.---"),
            if m.from_client { ">>>" } else { "<<<" },
            m.index,
            crate::ws::opcode_name(m.opcode)
        );
        if m.opcode == 8 {
            match m.data.get(..2) {
                Some(code) => {
                    let _ = writeln!(b, "{} {:?}", u16::from_be_bytes([code[0], code[1]]), one_line(&String::from_utf8_lossy(&m.data[2..])));
                }
                None => b.push_str("(no code)\n"),
            }
            continue;
        }
        let _ = write!(b, "{} bytes", m.length);
        if m.compressed {
            b.push_str("  (still compressed: it did not inflate)");
        }
        if m.truncated {
            let _ = write!(b, "  (cut: {} bytes of it are here, the frames have what was recorded)", m.data.len());
        }
        b.push('\n');
        if m.data.is_empty() {
            continue;
        }
        let cut = m.data.len() > WS_MESSAGE_SHOWN;
        let part = if cut || m.truncated { trim_partial_char(&m.data[..m.data.len().min(WS_MESSAGE_SHOWN)]) } else { &m.data[..] };
        if is_text(part) && !part.is_empty() {
            b.push_str(&head_line(one_line(&String::from_utf8_lossy(part)).as_bytes()));
            if cut {
                let _ = write!(b, " … {} more bytes", m.data.len() - part.len());
            }
        } else {
            b.push_str("[binary]");
            for byte in m.data.iter().take(32) {
                let _ = write!(b, " {byte:02x}");
            }
            if m.data.len() > 32 {
                b.push_str(" …");
            }
        }
        b.push('\n');
    }
    if shown < messages.len() {
        let _ = writeln!(b, "… {} more messages are not listed here", messages.len() - shown);
    }
    if more {
        let _ = writeln!(b, "… more frames follow in {file} than this list was made of");
    }
    b
}

/// `0x1301  TLS_AES_128_GCM_SHA256`: a number of the handshake with what it is called.
fn named(value: u64, name: fn(u16) -> Option<&'static str>) -> String {
    let id = u16::try_from(value).unwrap_or(u16::MAX);
    let name = if geist_fingerprint::is_grease(id) { Some("GREASE") } else { name(id) };
    format!("0x{value:04x}  {}", name.unwrap_or("(no name known)"))
}

/// A list of such numbers, one a line, under its title and count.
fn write_named_list(out: &mut String, title: &str, values: &serde_json::Value, name: fn(u16) -> Option<&'static str>) {
    let values: Vec<u64> = values.as_array().map(|list| list.iter().filter_map(|v| v.as_u64()).collect()).unwrap_or_default();
    let _ = writeln!(out, "{title} ({})", values.len());
    for value in values {
        let _ = writeln!(out, "  {}", named(value, name));
    }
}

fn text_list(values: &serde_json::Value) -> String {
    let list: Vec<String> = values.as_array().map(|list| list.iter().filter_map(|v| v.as_str()).map(one_line).collect()).unwrap_or_default();
    if list.is_empty() { "(none)".to_string() } else { list.join(", ") }
}

/// The name of a QUIC transport parameter (RFC 9000 18.2, and those of extensions a browser
/// sends); `None` for one not known here. A GREASE parameter's id is 31 × N + 27.
pub fn transport_parameter_name(id: u64) -> Option<&'static str> {
    Some(match id {
        0x00 => "original_destination_connection_id",
        0x01 => "max_idle_timeout",
        0x02 => "stateless_reset_token",
        0x03 => "max_udp_payload_size",
        0x04 => "initial_max_data",
        0x05 => "initial_max_stream_data_bidi_local",
        0x06 => "initial_max_stream_data_bidi_remote",
        0x07 => "initial_max_stream_data_uni",
        0x08 => "initial_max_streams_bidi",
        0x09 => "initial_max_streams_uni",
        0x0a => "ack_delay_exponent",
        0x0b => "max_ack_delay",
        0x0c => "disable_active_migration",
        0x0d => "preferred_address",
        0x0e => "active_connection_id_limit",
        0x0f => "initial_source_connection_id",
        0x10 => "retry_source_connection_id",
        0x11 => "version_information",
        0x20 => "max_datagram_frame_size",
        0x2ab2 => "grease_quic_bit",
        0x3128 => "google_connection_options",
        0x4752 => "google_version",
        0xff73db => "version_information (draft)",
        0xff04de1b => "min_ack_delay",
        _ => return None,
    })
}

/// `tls/NNNNNN.txt`: a client connection as text, made from its record
/// (`raw/conn/NNNNNN.json`). What the record does not have is said to be absent.
pub fn connection_text(record: &serde_json::Value) -> String {
    let text = |v: &serde_json::Value| v.as_str().map(one_line);
    let time = |v: &serde_json::Value| v.as_str().and_then(|t| t.get(11..23)).unwrap_or("-").to_string();
    let conn = record["conn"].as_u64().unwrap_or(0);
    let mut b = String::new();
    let _ = write!(
        b,
        "conn {conn}  client {}  target {}  via {}  {}",
        text(&record["client"]).unwrap_or_default(),
        text(&record["target"]).unwrap_or_else(|| "-".to_string()),
        // A word, or for a WireGuard peer the word and the peer's name.
        match text(&record["via"]["peer"]) {
            Some(peer) => format!("{} ({peer})", text(&record["via"]["kind"]).unwrap_or_default()),
            None => text(&record["via"]).unwrap_or_default(),
        },
        if record["intercepted"] == true { "intercepted" } else { "not read (tunnelled)" },
    );
    if let Some(alpn) = text(&record["alpn"]) {
        let _ = write!(b, "  alpn {alpn}");
    }
    match record["end"].as_str() {
        Some(_) => {
            let _ = writeln!(b, "\n{}  →  {}", time(&record["start"]), time(&record["end"]));
        }
        None => {
            let _ = writeln!(b, "\n{}  (open)", time(&record["start"]));
        }
    }

    let process = &record["process"];
    if let Some(pid) = process["pid"].as_u64() {
        let _ = writeln!(b, "process {} (pid {pid})  {}", text(&process["name"]).unwrap_or_default(), text(&process["path"]).unwrap_or_default());
    }

    let failed = text(&record["handshake_failed"]);
    if let Some(why) = &failed {
        let _ = writeln!(b, "tls handshake failed: {why}");
    }
    if record["events_incomplete"] == true {
        let _ = writeln!(b, "the event log (raw/conn/{conn:06}.events.jsonl) is incomplete: a write to it failed, and nothing was logged from then on");
    }

    let hello = &record["client_hello"];
    if hello.is_null() {
        // A handshake that failed without a hello on record is one whose hello never became
        // whole, or was none: that is not a connection without TLS.
        b.push_str(match failed {
            Some(_) => "\nno ClientHello on record: the client did not send one that could be read to its end\n",
            None => "\nnot TLS: the client sent no ClientHello on this connection\n",
        });
        return b;
    }
    let _ = writeln!(b, "\n>>> CLIENT HELLO (the fields in the client's order; every byte is in raw/conn/{conn:06}.json)");
    let _ = writeln!(b, "ja3       {}", text(&hello["ja3"]).unwrap_or_default());
    let _ = writeln!(b, "ja3 hash  {}", text(&hello["ja3_hash"]).unwrap_or_default());
    let _ = writeln!(b, "ja4       {}", text(&hello["ja4"]).unwrap_or_default());
    let _ = writeln!(b, "ja4_r     {}", text(&hello["ja4_r"]).unwrap_or_default());
    let _ = writeln!(b, "sni       {}", text(&hello["sni"]).unwrap_or_else(|| "(none)".to_string()));
    let _ = writeln!(b, "alpn      {}", text_list(&hello["alpn"]));
    let _ = writeln!(b, "version   {}", named(hello["legacy_version"].as_u64().unwrap_or(0), geist_fingerprint::version_name));
    write_named_list(&mut b, "supported versions", &hello["supported_versions"], geist_fingerprint::version_name);
    write_named_list(&mut b, "cipher suites", &hello["cipher_suites"], geist_fingerprint::cipher_name);
    let extensions = hello["extensions"].as_array().cloned().unwrap_or_default();
    let _ = writeln!(b, "extensions ({})", extensions.len());
    for extension in &extensions {
        let id = extension["id"].as_u64().unwrap_or(0);
        let name = match extension["name"].as_str() {
            Some(name) => name,
            None if geist_fingerprint::is_grease(u16::try_from(id).unwrap_or(u16::MAX)) => "GREASE",
            None => "(no name known)",
        };
        // Base64: four characters for every three bytes, padded.
        let data = extension["data"].as_str().unwrap_or_default();
        let bytes = data.len() / 4 * 3 - data.bytes().rev().take_while(|b| *b == b'=').count();
        let _ = writeln!(b, "  {id}  {name}  {bytes} bytes");
    }
    write_named_list(&mut b, "groups", &hello["groups"], geist_fingerprint::group_name);
    write_named_list(&mut b, "signature algorithms", &hello["signature_algorithms"], geist_fingerprint::sigalg_name);
    write_named_list(&mut b, "key shares", &hello["key_shares"], geist_fingerprint::group_name);

    let quic = &record["quic"];
    if !quic.is_null() {
        b.push_str("\n=== QUIC (the client's first Initial; the hello above came in its CRYPTO frames)\n");
        let _ = writeln!(b, "version   {}", text(&quic["version"]).unwrap_or_default());
        let _ = writeln!(b, "dcid      {}", text(&quic["dcid"]).filter(|c| !c.is_empty()).unwrap_or_else(|| "(empty)".to_string()));
        let _ = writeln!(b, "scid      {}", text(&quic["scid"]).filter(|c| !c.is_empty()).unwrap_or_else(|| "(empty)".to_string()));
        let _ = writeln!(b, "retry     {}", if quic["retry"] == true { "yes: the address was proven first" } else { "no" });
        let params = quic["transport_parameters"].as_array().cloned().unwrap_or_default();
        let _ = writeln!(b, "transport parameters ({})", params.len());
        for param in &params {
            let id = param[0].as_u64().unwrap_or(0);
            let value = param[1].as_str().unwrap_or_default();
            let _ = writeln!(b, "  0x{id:x}  {}  {}", transport_parameter_name(id).unwrap_or(if id % 31 == 27 && id >= 27 { "GREASE" } else { "(no name known)" }), if value.is_empty() { "(empty)" } else { value });
        }
    }

    let server = &record["server"];
    if !server.is_null() {
        b.push_str("\n<<< SERVER HELLO (what the proxy answered)\n");
        let numbered = |v: &serde_json::Value, name: fn(u16) -> Option<&'static str>| match v.as_u64() {
            Some(value) => named(value, name),
            None => "(not seen)".to_string(),
        };
        let _ = writeln!(b, "version       {}", numbered(&server["version"], geist_fingerprint::version_name));
        let _ = writeln!(b, "cipher suite  {}", numbered(&server["cipher_suite"], geist_fingerprint::cipher_name));
        let _ = writeln!(b, "alpn          {}", text(&server["alpn"]).unwrap_or_else(|| "(none)".to_string()));
        let certificates = server["certificate_der"].as_array().cloned().unwrap_or_default();
        match certificates.first().and_then(|leaf| leaf.as_str()) {
            Some(leaf) => {
                let bytes = leaf.len() / 4 * 3 - leaf.bytes().rev().take_while(|b| *b == b'=').count();
                let _ = writeln!(b, "certificate   {} (the leaf: {bytes} bytes of DER)", certificates.len());
            }
            None => b.push_str("certificate   (the handshake did not get that far)\n"),
        }
    }

    let h2 = &record["h2"];
    if !h2.is_null() {
        b.push_str("\n=== HTTP/2 (what the client said before and with its first request)\n");
        let pairs: Vec<String> = h2["settings"]
            .as_array()
            .map(|list| list.iter().map(|pair| format!("{}:{}", pair[0], pair[1])).collect())
            .unwrap_or_default();
        let _ = writeln!(b, "settings          {}", if pairs.is_empty() { "(none)".to_string() } else { pairs.join(", ") });
        let _ = writeln!(b, "window update     {}", h2["window_update"].as_u64().map_or("(none)".to_string(), |w| w.to_string()));
        let priorities: Vec<String> = h2["priorities"]
            .as_array()
            .map(|list| {
                list.iter()
                    .map(|p| format!("{}:{}:{}:{}", p["stream"], u8::from(p["exclusive"] == true), p["depends_on"], p["weight"]))
                    .collect()
            })
            .unwrap_or_default();
        let _ = writeln!(b, "priorities        {}", if priorities.is_empty() { "(none)".to_string() } else { priorities.join(", ") });
        let in_headers = &h2["headers_priority"];
        if in_headers.is_null() {
            b.push_str("headers priority  (none)\n");
        } else {
            let _ = writeln!(
                b,
                "headers priority  {}, depends on {}, weight {}",
                if in_headers["exclusive"] == true { "exclusive" } else { "not exclusive" },
                in_headers["depends_on"],
                in_headers["weight"]
            );
        }
        let _ = writeln!(b, "pseudo-headers    {}", text_list(&h2["pseudo_order"]));
        let _ = writeln!(b, "fingerprint       {}", text(&h2["fingerprint"]).unwrap_or_default());
    }

    b.push_str("\n=== UPSTREAM IDENTITY\n");
    let identity = &record["identity"];
    if identity.is_null() {
        b.push_str("(none on record: which identity each request to the site got is on the exchange, as `upstream`)\n");
    } else {
        let _ = write!(b, "{}", text(&identity["kind"]).unwrap_or_default());
        if let Some(profile) = text(&identity["profile"]) {
            let _ = write!(b, " {profile}");
        }
        match text(&identity["why"]).filter(|why| !why.is_empty()) {
            Some(why) => {
                let _ = writeln!(b, ": {why}");
            }
            None => b.push('\n'),
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use time::macros::datetime;

    fn body_text(bytes: &[u8], encoding: Option<&str>) -> String {
        let mut out = String::new();
        let body = Body { prefix: &bytes[..bytes.len().min(BODY_PREFIX)], size: bytes.len() as u64, file: "raw/000001.res" };
        write_body(&mut out, &body, encoding.map(str::as_bytes));
        out
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn a_quic_connection_shows_its_initial_and_named_transport_parameters() {
        let record = serde_json::json!({
            "conn": 3, "client": "10.77.0.2:50000", "target": "203.0.113.7:443", "via": {"kind": "wireguard", "peer": "iPhone"},
            "intercepted": true, "alpn": "h3", "start": "2026-12-01T10:00:00.000Z", "end": null,
            "transport": "quic",
            "quic": {"version": "0x00000001", "dcid": "8394c8f03e515708", "scid": "", "transport_parameters": [[1, "7530"], [15, ""], [0x3128, "4f524947"], [0x1a1a + 27 - 0x1a1a % 31, "00"]], "retry": false},
            "client_hello": {"ja3": "771,4865", "ja3_hash": "h", "ja4": "q13d0312h3_55b375c5d22e_178839b6cec1", "ja4_r": "r", "sni": "example.test", "alpn": ["h3"], "legacy_version": 771, "extensions": [], "record_version": null},
        });
        let text = connection_text(&record);
        assert!(text.contains("\n=== QUIC (the client's first Initial"), "{text}");
        assert!(text.contains("version   0x00000001\ndcid      8394c8f03e515708\nscid      (empty)\nretry     no\n"), "{text}");
        assert!(text.contains("transport parameters (4)\n  0x1  max_idle_timeout  7530\n  0xf  initial_source_connection_id  (empty)\n  0x3128  google_connection_options  4f524947\n"), "{text}");
        assert!(text.contains("  GREASE  00\n"), "{text}");
        assert!(text.contains("ja4       q13d0312h3"), "{text}");
        assert_eq!(transport_parameter_name(0x11), Some("version_information"));
        assert_eq!(transport_parameter_name(0x1234), None);
    }

    #[test]
    fn json_is_indented_two_spaces_without_touching_values() {
        let src = br#"{"a":1.0e5,"big":123456789012345678901234567890,"s":"x{,}:\u00e9\"","e":{},"l":[ ],"n":[1,{"k":null}],"t":true}"#;
        let want = r#"{
  "a": 1.0e5,
  "big": 123456789012345678901234567890,
  "s": "x{,}:\u00e9\"",
  "e": {},
  "l": [],
  "n": [
    1,
    {
      "k": null
    }
  ],
  "t": true
}"#;
        assert_eq!(indent_json(src).unwrap(), want);
        assert_eq!(indent_json(b" 12 ").unwrap(), "12");
        assert_eq!(indent_json(b"{\"a\":1} trailing"), None);
        assert_eq!(indent_json(b"hello"), None);
        assert_eq!(indent_json(b""), None);
    }

    #[test]
    fn empty_body_writes_nothing() {
        assert_eq!(body_text(b"", None), "");
    }

    #[test]
    fn text_body_ends_with_one_newline() {
        assert_eq!(body_text(b"hello", None), "\nhello\n");
        assert_eq!(body_text(b"hello\n", None), "\nhello\n");
        assert_eq!(body_text(b"{\"a\":[1,2]}", None), "\n{\n  \"a\": [\n    1,\n    2\n  ]\n}\n");
    }

    #[test]
    fn binary_body_is_a_pointer_to_the_raw_file() {
        assert_eq!(body_text(&[0xff, 0xfe, 0x00, 0x01], None), "\n[binary, 4 bytes, see raw/000001.res]\n");
        assert_eq!(body_text(b"nul\0inside", None), "\n[binary, 10 bytes, see raw/000001.res]\n");
    }

    #[test]
    fn long_text_is_cut_with_a_count_and_not_inside_a_character() {
        let long = vec![b'a'; 300 * 1024];
        let text = body_text(&long, None);
        assert!(text.starts_with("\naaaa"));
        assert!(text.ends_with("a\n… 51200 more bytes in raw/000001.res\n"), "{}", &text[text.len() - 80..]);
        assert_eq!(text.len(), 1 + TEXT_CAP + 1 + "… 51200 more bytes in raw/000001.res\n".len());

        // "é" is two bytes; an odd offset puts the cut inside one.
        let mut long = b"x".to_vec();
        long.extend("é".repeat(200_000).as_bytes());
        let text = body_text(&long, None);
        let shown = TEXT_CAP - 1;
        assert!(text.ends_with(&format!("é\n… {} more bytes in raw/000001.res\n", long.len() - shown)), "{}", &text[text.len() - 80..]);

        // Long JSON is cut like any text, not indented.
        let mut json = b"[".to_vec();
        json.extend(b"1,".repeat(200_000));
        json.extend(b"1]");
        assert!(body_text(&json, None).starts_with("\n[1,1,1,"));
    }

    #[test]
    fn encoded_bodies_are_decoded_and_say_so() {
        let json = br#"{"ok":true}"#;
        let want = "\n[decoded from gzip; the bytes as sent are in raw/000001.res]\n{\n  \"ok\": true\n}\n";
        assert_eq!(body_text(&gzip(json), Some("gzip")), want);
        assert_eq!(body_text(&gzip(json), Some(" GZIP ")), want);

        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(json).unwrap();
        assert!(body_text(&z.finish().unwrap(), Some("deflate")).contains("\"ok\": true"));
        let mut d = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        d.write_all(json).unwrap();
        assert!(body_text(&d.finish().unwrap(), Some("deflate")).contains("\"ok\": true"));

        let mut br = Vec::new();
        brotli::CompressorWriter::new(&mut br, 4096, 5, 22).write_all(json).unwrap();
        assert!(body_text(&br, Some("br")).starts_with("\n[decoded from br; "));
        assert!(body_text(&br, Some("br")).contains("\"ok\": true"));

        let zs = zstd::encode_all(&json[..], 3).unwrap();
        assert!(body_text(&zs, Some("zstd")).contains("\"ok\": true"));
    }

    #[test]
    fn body_that_does_not_decode_is_shown_as_it_is() {
        assert_eq!(body_text(b"not gzip at all", Some("gzip")), "\nnot gzip at all\n");
        let mut broken = gzip(&vec![b'a'; 10_000]);
        broken.truncate(broken.len() / 2);
        let n = broken.len();
        assert_eq!(body_text(&broken, Some("gzip")), format!("\n[binary, {n} bytes, see raw/000001.res]\n"));
        // A coding this does not know is left alone.
        assert_eq!(body_text(b"plain", Some("identity")), "\nplain\n");
    }

    #[test]
    fn long_decoded_body_is_cut_without_inflating_all_of_it() {
        let packed = gzip(&vec![b'a'; 5_000_000]);
        let text = body_text(&packed, Some("gzip"));
        let tail = format!(
            "a\n… more after the first {TEXT_CAP} decoded bytes; the whole body as sent ({} bytes, gzip) is in raw/000001.res\n",
            packed.len()
        );
        assert!(text.ends_with(&tail), "{}", &text[text.len() - 160..]);
        assert!(text.len() < TEXT_CAP + 400);
    }

    #[test]
    fn decoded_binary_points_at_the_raw_file() {
        let packed = gzip(&[0u8, 1, 2, 3]);
        assert_eq!(body_text(&packed, Some("gzip")), format!("\n[binary, {} bytes (gzip), see raw/000001.res]\n", packed.len()));
    }

    #[test]
    fn times_are_written_like_the_inspector() {
        let t = datetime!(2026-11-29 09:05:03.0074 UTC);
        assert_eq!(index_time(t), "2026-11-29T09:05:03.007Z");
        assert_eq!(stamp(t), "09:05:03.007");
        let t = t.to_offset(time::UtcOffset::from_hms(-5, -30, 0).unwrap());
        assert_eq!(index_time(t), "2026-11-29T03:35:03.007-05:30");
        assert_eq!(stamp(t), "03:35:03.007");
    }

    #[test]
    fn header_lines_stay_on_their_line() {
        let mut out = String::new();
        write_headers(&mut out, &[Header::new("X-A", b"one\r\ntwo"), Header::new("X-B", b"caf\xe9")]);
        assert_eq!(out, "X-A: one\\r\\ntwo\nX-B: caf\u{fffd}\n");
    }

    #[test]
    fn failed_exchange_without_a_response_shows_request_and_error() {
        let start = datetime!(2026-11-29 10:00:00 UTC);
        let text = exchange_text(&ExchangeView {
            seq: 7,
            client: "127.0.0.1:1",
            host: "h.test",
            upstream: "profile:chrome_149",
            proto: "HTTP/1.1",
            start,
            headers_at: None,
            end: Some(start + time::Duration::milliseconds(30)),
            notes: &[],
            conn: None,
            stream: None,
            identity: None,
            timings: crate::session::Timings::default(),
            incomplete: false,
            unfinished: false,
            method: "GET",
            url: "http://h.test/",
            req_headers: &[Header::new("Host", b"h.test")],
            req_headers_normalised: false,
            req_head: None,
            req_body: Body { prefix: b"", size: 0, file: "raw/000007.req" },
            req_trailers: &[],
            response: None,
            error: Some("connection refused"),
        });
        assert_eq!(
            text,
            "#7  client 127.0.0.1:1  host h.test  role proxy  upstream profile:chrome_149  HTTP/1.1\n\
             10:00:00.000  →  10:00:00.030  (30 ms, no response head)\n\
             \n>>> REQUEST (as the client sent it)\nGET http://h.test/\nHost: h.test\n\
             \n<<< ERROR\nconnection refused\n"
        );
    }
}
