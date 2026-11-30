//! HTTP/1 heads and body framing. Header order and the spelling of names are kept exactly
//! as received: that is what this proxy is for.
//!
//! The head is parsed with `httparse`; the body reader is by hand. Transfer coding
//! (chunked) belongs to the hop and is removed; content codings (gzip, br) are left alone.

use std::fmt;
use std::io;

use bytes::Bytes;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, BufReader};

/// One header line. `name` is spelled exactly as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: Vec<u8>,
}

impl Header {
    pub fn new(name: &str, value: &[u8]) -> Header {
        Header { name: name.to_string(), value: value.to_vec() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    /// The minor version: `1` for HTTP/1.1, `0` for HTTP/1.0.
    pub version: u8,
    pub headers: Vec<Header>,
    /// The head's bytes exactly as read, up to and including the blank line.
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub reason: String,
    /// The minor version, as in [`RequestHead`].
    pub version: u8,
    pub headers: Vec<Header>,
}

/// How a message's body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No body.
    None,
    Length(u64),
    Chunked,
    /// Everything until the connection closes (responses only).
    UntilClose,
}

/// The largest head that is read. A longer one is refused, not buffered.
pub const MAX_HEAD: usize = 64 * 1024;

const MAX_HEADERS: usize = 256;
const MAX_CHUNK_LINE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadError {
    /// More than [`MAX_HEAD`] bytes without the head ending.
    TooLarge,
    /// Not an HTTP/1 request head; the text says what was wrong.
    Malformed(String),
    /// The connection ended (or failed) before a whole head arrived.
    Closed,
}

impl fmt::Display for HeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeadError::TooLarge => write!(f, "request head larger than {MAX_HEAD} bytes"),
            HeadError::Malformed(why) => write!(f, "malformed request head: {why}"),
            HeadError::Closed => f.write_str("connection closed before a complete request head"),
        }
    }
}

impl std::error::Error for HeadError {}

/// The first value of the header `name`, compared without regard to case.
pub fn header<'a>(headers: &'a [Header], name: &str) -> Option<&'a [u8]> {
    headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.as_slice())
}

/// `Some(head)` when `bytes` begins with a whole head, `None` when it is only a start.
fn parse_head(bytes: &[u8]) -> Result<Option<RequestHead>, HeadError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let len = match req.parse(bytes) {
        Ok(httparse::Status::Complete(len)) => len,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(e) => return Err(HeadError::Malformed(e.to_string())),
    };
    let head = RequestHead {
        method: req.method.unwrap_or_default().to_string(),
        target: req.path.unwrap_or_default().to_string(),
        version: req.version.unwrap_or(1),
        headers: req.headers.iter().map(|h| Header::new(h.name, h.value)).collect(),
        raw: bytes[..len].to_vec(),
    };
    check_body_length(&head.headers)?;
    Ok(Some(head))
}

/// A head whose body length can be read two ways is refused: the proxy and the site must
/// never disagree on where a request ends.
fn check_body_length(headers: &[Header]) -> Result<(), HeadError> {
    let mut length: Option<u64> = None;
    for h in headers.iter().filter(|h| h.name.eq_ignore_ascii_case("content-length")) {
        let n = parse_length(&h.value).ok_or_else(|| HeadError::Malformed("invalid content-length".to_string()))?;
        if length.is_some_and(|seen| seen != n) {
            return Err(HeadError::Malformed("conflicting content-length headers".to_string()));
        }
        length = Some(n);
    }
    let coded = headers.iter().any(|h| h.name.eq_ignore_ascii_case("transfer-encoding"));
    if coded && !is_chunked(headers) {
        return Err(HeadError::Malformed("transfer-encoding without chunked as its last coding".to_string()));
    }
    // The classic request-smuggling head: one reader frames by the length, another by the
    // chunks. It is not forwarded in either reading.
    if coded && length.is_some() {
        return Err(HeadError::Malformed("both content-length and transfer-encoding: the body's end is ambiguous".to_string()));
    }
    Ok(())
}

fn parse_length(value: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(value).ok()?.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Whether the last transfer coding named is `chunked`.
fn is_chunked(headers: &[Header]) -> bool {
    headers
        .iter()
        .rfind(|h| h.name.eq_ignore_ascii_case("transfer-encoding"))
        .and_then(|h| h.value.rsplit(|b| *b == b',').next())
        .is_some_and(|last| last.trim_ascii().eq_ignore_ascii_case(b"chunked"))
}

/// The position just past the first blank line that ends at or after `from`, if there is one.
fn blank_line(bytes: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while let Some(at) = bytes[i..].iter().position(|b| *b == b'\n').map(|p| p + i) {
        match &bytes[at + 1..] {
            [b'\n', ..] => return Some(at + 2),
            [b'\r', b'\n', ..] => return Some(at + 3),
            _ => i = at + 1,
        }
    }
    None
}

/// Reads one request head, taking nothing past its blank line from `r`.
pub async fn read_request_head<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> Result<RequestHead, HeadError> {
    read_request_head_keeping(r, &mut Vec::new()).await
}

/// [`read_request_head`], with the bytes it read left in `seen` when it fails: what a
/// refused head was, up to [`MAX_HEAD`] bytes and no further than its blank line when it
/// had one. (A head that is returned carries its own bytes in [`RequestHead::raw`].)
pub async fn read_request_head_keeping<R: AsyncRead + Unpin>(r: &mut BufReader<R>, seen: &mut Vec<u8>) -> Result<RequestHead, HeadError> {
    let result = read_head_into(r, seen).await;
    seen.truncate(MAX_HEAD);
    result
}

async fn read_head_into<R: AsyncRead + Unpin>(r: &mut BufReader<R>, acc: &mut Vec<u8>) -> Result<RequestHead, HeadError> {
    acc.clear();
    let mut first_line_checked = false;
    loop {
        let buf = match r.fill_buf().await {
            Ok(buf) => buf,
            Err(_) => return Err(HeadError::Closed),
        };
        if buf.is_empty() {
            // The end. What did arrive may still have been garbage rather than a start.
            return Err(parse_head(acc).err().unwrap_or(HeadError::Closed));
        }
        let start = acc.len();
        let take = buf.len().min(MAX_HEAD + 1 - start);
        acc.extend_from_slice(&buf[..take]);

        // A head can only be complete where a blank line is, so that is the only place it
        // is parsed: a client feeding bytes one by one does not buy a parse with each.
        let mut from = start.saturating_sub(2);
        while let Some(end) = blank_line(acc, from) {
            match parse_head(&acc[..end]) {
                Ok(Some(head)) => {
                    let len = head.raw.len();
                    r.consume(len.saturating_sub(start));
                    return if len > MAX_HEAD { Err(HeadError::TooLarge) } else { Ok(head) };
                }
                // Empty lines before the request line: keep looking.
                Ok(None) => from = end - 1,
                Err(e) => {
                    // What follows the blank line is not the head's.
                    acc.truncate(end);
                    return Err(e);
                }
            }
        }
        r.consume(take);
        if acc.len() > MAX_HEAD {
            return Err(HeadError::TooLarge);
        }
        // Garbage is known as such from its first line; do not wait for a blank line that
        // may never come.
        if !first_line_checked && acc.iter().skip_while(|b| matches!(**b, b'\r' | b'\n')).any(|b| *b == b'\n') {
            first_line_checked = true;
            parse_head(acc)?;
        }
    }
}

/// The lines of a head as its bytes have them: without their line ends, without empty
/// lines before the first, up to the blank line.
pub fn head_lines(raw: &[u8]) -> Vec<&[u8]> {
    raw.split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .skip_while(|line| line.is_empty())
        .take_while(|line| !line.is_empty())
        .collect()
}

/// What of a head's spelling is not carried on to the site: the proxy forwards header
/// lines as `Name: value` with CRLF, and the record must say when the client's bytes were
/// not that. Empty when they were.
pub fn spelling_notes(head: &RequestHead) -> Vec<String> {
    let mut notes = Vec::new();
    let lines = head_lines(&head.raw);
    let respelled: Vec<&str> = head
        .headers
        .iter()
        .zip(lines.iter().skip(1))
        .filter(|(h, line)| {
            let mut forwarded = h.name.as_bytes().to_vec();
            forwarded.extend_from_slice(b": ");
            forwarded.extend_from_slice(&h.value);
            forwarded != **line
        })
        .map(|(h, _)| h.name.as_str())
        .collect();
    if !respelled.is_empty() {
        notes.push(format!(
            "the white space of {} header line(s) was not forwarded as the client sent it ({}): the request went on with \
             `Name: value`; the lines as sent are shown here and are in raw/ (.reqhead)",
            respelled.len(),
            respelled.join(", ")
        ));
    }
    let bare_lf = head.raw.iter().enumerate().any(|(i, b)| *b == b'\n' && (i == 0 || head.raw[i - 1] != b'\r'));
    if bare_lf {
        notes.push("the client ended lines of the head with LF alone; the request went on with CRLF".to_string());
    }
    notes
}

/// Reads one response head, taking nothing past its blank line from `r`. Returns it parsed
/// and as the bytes received.
pub async fn read_response_head<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<(ResponseHead, Vec<u8>), HeadError> {
    let mut acc: Vec<u8> = Vec::new();
    loop {
        let buf = match r.fill_buf().await {
            Ok(buf) if !buf.is_empty() => buf,
            _ => return Err(HeadError::Closed),
        };
        let start = acc.len();
        let take = buf.len().min(MAX_HEAD + 1 - start);
        acc.extend_from_slice(&buf[..take]);
        if let Some(end) = blank_line(&acc, start.saturating_sub(2)) {
            r.consume(end - start);
            acc.truncate(end);
            let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut res = httparse::Response::new(&mut headers);
            return match res.parse(&acc) {
                Ok(httparse::Status::Complete(_)) => Ok((
                    ResponseHead {
                        status: res.code.unwrap_or(0),
                        reason: res.reason.unwrap_or_default().to_string(),
                        version: res.version.unwrap_or(1),
                        headers: res.headers.iter().map(|h| Header::new(h.name, h.value)).collect(),
                    },
                    acc,
                )),
                Ok(httparse::Status::Partial) => Err(HeadError::Malformed("incomplete response head".to_string())),
                Err(e) => Err(HeadError::Malformed(e.to_string())),
            };
        }
        r.consume(take);
        if acc.len() > MAX_HEAD {
            return Err(HeadError::TooLarge);
        }
    }
}

/// How the body of a request is delimited. A head from [`read_request_head`] is never
/// ambiguous about it.
pub fn request_framing(head: &RequestHead) -> Framing {
    if is_chunked(&head.headers) {
        return Framing::Chunked;
    }
    match header(&head.headers, "content-length").and_then(parse_length) {
        Some(n) => Framing::Length(n),
        None => Framing::None,
    }
}

/// How the body of a response to a `request_method` request is delimited.
pub fn response_framing(request_method: &str, head: &ResponseHead) -> Framing {
    let no_body = request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&head.status)
        || head.status == 204
        || head.status == 304
        || (request_method.eq_ignore_ascii_case("CONNECT") && (200..300).contains(&head.status));
    if no_body {
        return Framing::None;
    }
    if is_chunked(&head.headers) {
        return Framing::Chunked;
    }
    match header(&head.headers, "content-length").and_then(parse_length) {
        Some(n) => Framing::Length(n),
        None => Framing::UntilClose,
    }
}

/// The head as bytes for the wire: headers in the order and spelling given.
pub fn write_response_head(head: &ResponseHead) -> Vec<u8> {
    let mut out = format!("HTTP/1.{} {} {}\r\n", head.version, head.status, head.reason).into_bytes();
    for h in &head.headers {
        out.extend_from_slice(h.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(&h.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

enum State {
    Done,
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers(usize),
    UntilClose,
}

/// Reads a message body off a connection, yielding it decoded (de-chunked) piece by piece
/// as it arrives, and stopping exactly at its end so the next message can be read.
///
/// `r` is usually `&mut BufReader<_>`. Trailers of a chunked body are read and kept
/// ([`take_trailers`](Self::take_trailers)). [`chunk`](Self::chunk) is cancel safe: dropping
/// its future loses no bytes.
pub struct BodyReader<R> {
    r: R,
    state: State,
    line: Vec<u8>,
    trailers: Vec<Header>,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

fn cut_short() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed before the end of the body")
}

impl<R: AsyncBufRead + Unpin> BodyReader<R> {
    pub fn new(r: R, framing: Framing) -> BodyReader<R> {
        let state = match framing {
            Framing::None | Framing::Length(0) => State::Done,
            Framing::Length(n) => State::Length(n),
            Framing::Chunked => State::ChunkSize,
            Framing::UntilClose => State::UntilClose,
        };
        BodyReader { r, state, line: Vec::new(), trailers: Vec::new() }
    }

    /// The fields that followed the last chunk, once the body has been read to its end. A
    /// line without a colon is kept as a name without a value.
    pub fn take_trailers(&mut self) -> Vec<Header> {
        std::mem::take(&mut self.trailers)
    }

    /// Whether the body has been read to its end.
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    pub fn into_inner(self) -> R {
        self.r
    }

    /// Returns when the connection ends (or fails) after the body has been read to its
    /// end: the peer hung up while it was owed an answer. While the body is not done, or
    /// when bytes arrive instead (the next request, sent early), it never returns: then
    /// nothing can be told without taking those bytes. Cancel safe.
    ///
    /// A peer that only closes its sending side looks the same from here and is taken to
    /// have hung up.
    pub async fn peer_closed(&mut self) {
        if self.is_done() && !self.r.fill_buf().await.is_ok_and(|buf| !buf.is_empty()) {
            return;
        }
        std::future::pending().await
    }

    /// The next piece of the body, never empty; `None` at its end.
    pub async fn chunk(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            match self.state {
                State::Done => return Ok(None),
                State::Length(left) | State::ChunkData(left) => {
                    let buf = self.r.fill_buf().await?;
                    if buf.is_empty() {
                        return Err(cut_short());
                    }
                    let take = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    let piece = Bytes::copy_from_slice(&buf[..take]);
                    self.r.consume(take);
                    let left = left - take as u64;
                    self.state = match self.state {
                        State::Length(_) if left == 0 => State::Done,
                        State::Length(_) => State::Length(left),
                        _ if left == 0 => State::ChunkEnd,
                        _ => State::ChunkData(left),
                    };
                    return Ok(Some(piece));
                }
                State::UntilClose => {
                    let buf = self.r.fill_buf().await?;
                    if buf.is_empty() {
                        self.state = State::Done;
                        return Ok(None);
                    }
                    let piece = Bytes::copy_from_slice(buf);
                    self.r.consume(piece.len());
                    return Ok(Some(piece));
                }
                State::ChunkSize => {
                    let line = self.read_line(MAX_CHUNK_LINE).await?;
                    let digits = line.split(|b| *b == b';').next().unwrap_or_default().trim_ascii();
                    if digits.is_empty() || digits.len() > 16 || !digits.iter().all(u8::is_ascii_hexdigit) {
                        return Err(invalid("invalid chunk size"));
                    }
                    // Hex digits only, sixteen at most: both steps below cannot fail.
                    let size = u64::from_str_radix(std::str::from_utf8(digits).unwrap_or("0"), 16).unwrap_or(0);
                    self.state = if size == 0 { State::Trailers(0) } else { State::ChunkData(size) };
                }
                State::ChunkEnd => {
                    if !self.read_line(MAX_CHUNK_LINE).await?.is_empty() {
                        return Err(invalid("chunk data not followed by a line break"));
                    }
                    self.state = State::ChunkSize;
                }
                State::Trailers(seen) => {
                    let line = self.read_line(MAX_HEAD).await?;
                    if line.is_empty() {
                        self.state = State::Done;
                        return Ok(None);
                    }
                    let seen = seen + line.len();
                    if seen > MAX_HEAD {
                        return Err(invalid("trailers too large"));
                    }
                    let (name, value) = match line.iter().position(|b| *b == b':') {
                        Some(colon) => (&line[..colon], line[colon + 1..].trim_ascii()),
                        None => (&line[..], &b""[..]),
                    };
                    self.trailers.push(Header::new(&String::from_utf8_lossy(name), value));
                    self.state = State::Trailers(seen);
                }
            }
        }
    }

    /// One line without its line break. What has arrived of an unfinished line is kept in
    /// `self.line`, so the future can be dropped and the call made again.
    async fn read_line(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        loop {
            let buf = self.r.fill_buf().await?;
            if buf.is_empty() {
                return Err(cut_short());
            }
            match buf.iter().position(|b| *b == b'\n') {
                Some(at) => {
                    self.line.extend_from_slice(&buf[..at]);
                    self.r.consume(at + 1);
                    let mut line = std::mem::take(&mut self.line);
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return if line.len() > limit { Err(invalid("line too long")) } else { Ok(line) };
                }
                None => {
                    let n = buf.len();
                    self.line.extend_from_slice(buf);
                    self.r.consume(n);
                    if self.line.len() > limit {
                        return Err(invalid("line too long"));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    /// Hands its bytes over one at a time, as a slow network would.
    struct OneByte<'a>(&'a [u8]);

    impl AsyncRead for OneByte<'_> {
        fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            if let Some((first, rest)) = self.0.split_first() {
                buf.put_slice(&[*first]);
                self.0 = rest;
            }
            Poll::Ready(Ok(()))
        }
    }

    async fn parse(input: &[u8]) -> Result<RequestHead, HeadError> {
        read_request_head(&mut BufReader::new(input)).await
    }

    fn pairs(headers: &[Header]) -> Vec<(&str, &str)> {
        headers.iter().map(|h| (h.name.as_str(), std::str::from_utf8(&h.value).unwrap())).collect()
    }

    fn response(status: u16, headers: &[(&str, &str)]) -> ResponseHead {
        ResponseHead {
            status,
            reason: "X".into(),
            version: 1,
            headers: headers.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect(),
        }
    }

    async fn body(input: &[u8], framing: Framing) -> io::Result<Vec<u8>> {
        let mut r = BufReader::new(input);
        let mut body = BodyReader::new(&mut r, framing);
        let mut out = Vec::new();
        while let Some(chunk) = body.chunk().await? {
            assert!(!chunk.is_empty());
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    #[tokio::test]
    async fn response_head_is_read_exactly_and_kept_as_bytes() {
        let wire = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nX-a: 1\r\n\r\n\x81\x05hello";
        let mut r = BufReader::new(&wire[..]);
        let (head, raw) = read_response_head(&mut r).await.unwrap();
        assert_eq!((head.status, head.reason.as_str(), head.version), (101, "Switching Protocols", 1));
        assert_eq!(head.headers, [Header::new("Upgrade", b"websocket"), Header::new("X-a", b"1")]);
        assert_eq!(raw, &wire[..wire.len() - 7]);
        // What follows the head is still there to be read.
        let mut rest = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut r, &mut rest).await.unwrap();
        assert_eq!(rest, b"\x81\x05hello");
        assert!(matches!(read_response_head(&mut BufReader::new(&b"HTTP/1.1 200"[..])).await, Err(HeadError::Closed)));
        assert!(matches!(read_response_head(&mut BufReader::new(&b"nonsense\r\n\r\n"[..])).await, Err(HeadError::Malformed(_))));
    }

    #[tokio::test]
    async fn keeps_order_and_case() {
        let input = b"GET /a HTTP/1.1\r\nhOsT: x\r\nX-B: 2\r\nx-a: 1\r\n\r\n";
        let head = parse(input).await.unwrap();
        assert_eq!(head.method, "GET");
        assert_eq!(head.target, "/a");
        assert_eq!(head.version, 1);
        assert_eq!(pairs(&head.headers), [("hOsT", "x"), ("X-B", "2"), ("x-a", "1")]);
        assert_eq!(head.raw, input);
    }

    #[tokio::test]
    async fn duplicate_and_mixed_case_headers_survive() {
        let head = parse(b"GET / HTTP/1.1\r\nCookie: a=1\r\nX: y\r\ncookie: b=2\r\n\r\n").await.unwrap();
        assert_eq!(pairs(&head.headers), [("Cookie", "a=1"), ("X", "y"), ("cookie", "b=2")]);
        assert_eq!(header(&head.headers, "COOKIE"), Some(&b"a=1"[..]));
        assert_eq!(header(&head.headers, "nope"), None);
    }

    #[tokio::test]
    async fn head_over_64k_is_too_large() {
        let mut input = b"GET / HTTP/1.1\r\nX-Big: ".to_vec();
        input.extend(std::iter::repeat_n(b'a', MAX_HEAD));
        // Too large whether or not its end ever comes.
        assert_eq!(parse(&input).await.unwrap_err(), HeadError::TooLarge);
        input.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse(&input).await.unwrap_err(), HeadError::TooLarge);

        // One that just fits is read.
        let mut fits = b"GET / HTTP/1.1\r\nX-Big: ".to_vec();
        let pad = MAX_HEAD - fits.len() - 4;
        fits.extend(std::iter::repeat_n(b'a', pad));
        fits.extend_from_slice(b"\r\n\r\n");
        assert_eq!(fits.len(), MAX_HEAD);
        assert_eq!(parse(&fits).await.unwrap().raw.len(), MAX_HEAD);
    }

    #[tokio::test]
    async fn garbage_request_line_is_malformed() {
        for input in [&b"\x16\x03\x01\x02\x00\x01\x00\r\n\r\n"[..], b"NOT A REQUEST\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n"] {
            assert!(matches!(parse(input).await, Err(HeadError::Malformed(_))), "{input:?}");
        }
        // Known as garbage from its first line, without waiting for a blank line that may
        // never come.
        let (mut client, server) = tokio::io::duplex(1024);
        tokio::io::AsyncWriteExt::write_all(&mut client, b"NOT A REQUEST\r\n").await.unwrap();
        let got = read_request_head(&mut BufReader::new(server)).await;
        assert!(matches!(got, Err(HeadError::Malformed(_))), "{got:?}");
    }

    #[tokio::test]
    async fn ambiguous_body_length_is_malformed() {
        for input in [
            &b"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
        ] {
            assert!(matches!(parse(input).await, Err(HeadError::Malformed(_))), "{input:?}");
        }
    }

    #[tokio::test]
    async fn eof_before_blank_line_is_closed() {
        assert_eq!(parse(b"").await.unwrap_err(), HeadError::Closed);
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost: x\r\n").await.unwrap_err(), HeadError::Closed);
        assert_eq!(parse(b"GET / HT").await.unwrap_err(), HeadError::Closed);
    }

    #[tokio::test]
    async fn head_split_across_reads_parses() {
        let input = b"GET /a HTTP/1.1\r\nhOsT: x\r\nX-B: 2\r\nx-a: 1\r\n\r\nNEXT";
        let mut r = BufReader::new(OneByte(input));
        let head = read_request_head(&mut r).await.unwrap();
        assert_eq!(pairs(&head.headers), [("hOsT", "x"), ("X-B", "2"), ("x-a", "1")]);
        assert_eq!(head.raw, &input[..input.len() - 4]);
        // Nothing past the blank line was taken.
        let mut rest = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut r, &mut rest).await.unwrap();
        assert_eq!(rest, b"NEXT");
    }

    #[tokio::test]
    async fn framing_rules() {
        async fn req(h: &str) -> Framing {
            request_framing(&parse(format!("POST / HTTP/1.1\r\n{h}\r\n").as_bytes()).await.unwrap())
        }
        assert_eq!(req("Content-Length: 5\r\n").await, Framing::Length(5));
        assert_eq!(req("content-length: 5\r\n").await, Framing::Length(5));
        assert_eq!(req("Transfer-Encoding: chunked\r\n").await, Framing::Chunked);
        assert_eq!(req("transfer-encoding: gzip, Chunked\r\n").await, Framing::Chunked);
        // A length beside chunked is two readings of one body: refused (it used to be read
        // as chunked here and forwarded by its length).
        let both = parse(b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").await;
        assert!(matches!(both, Err(HeadError::Malformed(_))), "{both:?}");
        assert_eq!(req("").await, Framing::None);

        assert_eq!(response_framing("GET", &response(200, &[("Content-Length", "5")])), Framing::Length(5));
        assert_eq!(response_framing("GET", &response(200, &[("Transfer-Encoding", "chunked")])), Framing::Chunked);
        assert_eq!(response_framing("HEAD", &response(200, &[("Content-Length", "5")])), Framing::None);
        assert_eq!(response_framing("head", &response(200, &[("Content-Length", "5")])), Framing::None);
        assert_eq!(response_framing("GET", &response(204, &[])), Framing::None);
        assert_eq!(response_framing("GET", &response(304, &[("Content-Length", "5")])), Framing::None);
        assert_eq!(response_framing("GET", &response(101, &[])), Framing::None);
        assert_eq!(response_framing("GET", &response(200, &[])), Framing::UntilClose);
    }

    #[tokio::test]
    async fn chunked_body_is_dechunked() {
        let input = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
        let mut r = BufReader::new(&input[..]);
        let mut body = BodyReader::new(&mut r, Framing::Chunked);
        let mut out = Vec::new();
        while let Some(chunk) = body.chunk().await.unwrap() {
            out.extend_from_slice(&chunk);
        }
        assert_eq!(out, b"Wikipedia");
        assert!(body.is_done());
        assert_eq!(body.chunk().await.unwrap(), None);
        // The reader stopped exactly at the end: the next request is still there.
        let next = read_request_head(&mut r).await.unwrap();
        assert_eq!(next.target, "/next");

        // One byte at a time, with a chunk extension, upper-case hex and a trailer.
        let input = b"A;x=y\r\n0123456789\r\n1\r\n!\r\n0\r\nTrailer: t\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
        let mut r = BufReader::new(OneByte(input));
        let mut body = BodyReader::new(&mut r, Framing::Chunked);
        let mut out = Vec::new();
        while let Some(chunk) = body.chunk().await.unwrap() {
            out.extend_from_slice(&chunk);
        }
        assert_eq!(out, b"0123456789!");
        assert_eq!(read_request_head(&mut r).await.unwrap().target, "/next");
    }

    #[tokio::test]
    async fn broken_chunked_body_is_an_error() {
        assert_eq!(body(b"zz\r\nabc\r\n0\r\n\r\n", Framing::Chunked).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(body(b"3\r\nabcXX0\r\n\r\n", Framing::Chunked).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(body(b"5\r\nab", Framing::Chunked).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(body(b"ffffffffffffffffff\r\n", Framing::Chunked).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn length_and_until_close_bodies() {
        let input = b"helloGET /next HTTP/1.1\r\n\r\n";
        let mut r = BufReader::new(&input[..]);
        let mut b = BodyReader::new(&mut r, Framing::Length(5));
        assert_eq!(&b.chunk().await.unwrap().unwrap()[..], b"hello");
        assert_eq!(b.chunk().await.unwrap(), None);
        assert_eq!(read_request_head(&mut r).await.unwrap().target, "/next");

        assert_eq!(body(b"hel", Framing::Length(5)).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(body(b"anything", Framing::None).await.unwrap(), b"");
        assert_eq!(body(b"", Framing::Length(0)).await.unwrap(), b"");
        assert_eq!(body(b"to the end", Framing::UntilClose).await.unwrap(), b"to the end");
    }

    #[test]
    fn write_response_head_keeps_order_and_case() {
        let head = ResponseHead {
            status: 404,
            reason: "Not Found".into(),
            version: 1,
            headers: vec![Header::new("x-B", b"2"), Header::new("Set-Cookie", b"a=1"), Header::new("set-cookie", b"b=2"), Header::new("X-a", b"1")],
        };
        assert_eq!(
            write_response_head(&head),
            b"HTTP/1.1 404 Not Found\r\nx-B: 2\r\nSet-Cookie: a=1\r\nset-cookie: b=2\r\nX-a: 1\r\n\r\n"
        );
        let old = ResponseHead { status: 200, reason: String::new(), version: 0, headers: vec![] };
        assert_eq!(write_response_head(&old), b"HTTP/1.0 200 \r\n\r\n");
    }
}
