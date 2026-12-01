//! WebSocket: the frames of an upgraded connection, read off the bytes as they are copied.
//!
//! Nothing here is in the path of a byte. The copy forwards what it read and then shows it
//! to a [`Tap`], which cuts the stream of one direction into frames; a [`Recorder`] writes
//! each frame as one line of `raw/ws/NNNNNN.jsonl` (NNNNNN is the exchange's number):
//!
//! ```json
//! {"t":"…","dir":"in","opcode":"text","fin":true,"rsv1":false,"masked":true,"length":5,"payload_b64":"aGVsbG8=","truncated":false}
//! ```
//!
//! `dir` is `in` from the client and `out` from the site. `payload_b64` is the payload
//! with the mask taken off and nothing else done to it (not inflated, fragments not
//! joined), at most [`WS_RECORD_CAP`] bytes of it; `length` is always the real length, and
//! `truncated` says that the two differ. Messages, which is what one wants to read, are
//! made from these lines when they are asked for ([`messages`]).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::{Decompress, FlushDecompress, Status};
use serde_json::{Value, json};

use crate::http1::Header;
use crate::render;
use crate::session::Session;

/// How much of one frame's payload is recorded. A longer frame passes whole all the same.
pub const WS_RECORD_CAP: usize = 1 << 20;

/// How much of one inflated message is kept when messages are read back: a small message
/// can inflate to a thousand times its size.
pub const WS_INFLATE_CAP: usize = 16 << 20;

/// How much of a connection's messages [`messages`] keeps, and how much it inflates. Every
/// caller says it: a small file of frames can inflate to gigabytes, message by message,
/// each of them under [`WS_INFLATE_CAP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keep {
    /// The most that is kept of one message's payload.
    pub each: usize,
    /// The most that is kept of all messages together. Past it a message has no data (or
    /// the part that still fitted) and is `truncated`; its `length` is the real one.
    pub total: usize,
    /// The most that is inflated at all, kept or not. Past it nothing more is inflated:
    /// the compressed messages that follow are returned as they were recorded, marked
    /// `compressed` (what is kept of them counts as of any other message).
    pub inflate: usize,
}

impl Keep {
    /// For whoever shows or hands out whole messages (the window, the Data API, `show`):
    /// one message up to [`WS_INFLATE_CAP`], all of them together twice that.
    pub const VIEW: Keep = Keep { each: WS_INFLATE_CAP, total: 32 << 20, inflate: 64 << 20 };
}

/// Where the frames of exchange `seq` are, relative to the session directory.
pub(crate) fn file_name(seq: u64) -> String {
    format!("raw/ws/{seq:06}.jsonl")
}

/// One frame as it passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    /// Set on the first frame of a message compressed with permessage-deflate.
    pub rsv1: bool,
    pub opcode: u8,
    pub masked: bool,
    /// The payload's length on the wire.
    pub length: u64,
    /// The payload without its mask: all of it, or its first [`WS_RECORD_CAP`] bytes.
    pub payload: Vec<u8>,
    pub truncated: bool,
}

/// Cuts the bytes of one direction into frames, however they arrive. It never holds more
/// than [`WS_RECORD_CAP`] of a payload, and after bytes that cannot be a frame header it
/// stops for good: from there on nobody knows where a frame begins.
pub struct Tap {
    head: [u8; 14],
    have: usize,
    /// The frame whose payload is passing, its mask and how much of the payload has passed.
    current: Option<Frame>,
    key: Option<[u8; 4]>,
    passed: u64,
    framed: u64,
    broken: bool,
}

impl Default for Tap {
    fn default() -> Tap {
        Tap::new()
    }
}

/// How long the header is that begins with these bytes, as far as they say.
fn header_len(head: &[u8]) -> usize {
    if head.len() < 2 {
        return 2;
    }
    let extended = match head[1] & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    2 + extended + if head[1] & 0x80 != 0 { 4 } else { 0 }
}

impl Tap {
    pub fn new() -> Tap {
        Tap { head: [0; 14], have: 0, current: None, key: None, passed: 0, framed: 0, broken: false }
    }

    /// Whether bytes came that cannot be a frame header. Nothing is parsed after them.
    pub fn broken(&self) -> bool {
        self.broken
    }

    /// How many of the bytes fed made whole frames (headers included).
    pub fn framed(&self) -> u64 {
        self.framed
    }

    /// The next bytes of the stream. Every frame they complete is appended to `out`.
    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<Frame>) {
        let mut rest = bytes;
        while !rest.is_empty() && !self.broken {
            let Some(frame) = &mut self.current else {
                rest = self.feed_header(rest, out);
                continue;
            };
            let take = usize::try_from(frame.length - self.passed).unwrap_or(usize::MAX).min(rest.len());
            let keep = take.min(WS_RECORD_CAP - frame.payload.len());
            match self.key {
                Some(key) => {
                    let at = (self.passed % 4) as usize;
                    frame.payload.extend(rest[..keep].iter().enumerate().map(|(i, b)| b ^ key[(at + i) % 4]));
                }
                None => frame.payload.extend_from_slice(&rest[..keep]),
            }
            self.passed += take as u64;
            rest = &rest[take..];
            if self.passed == frame.length {
                self.emit(out);
            }
        }
    }

    /// Takes header bytes off `rest`; once the header is whole, the frame begins.
    fn feed_header<'a>(&mut self, mut rest: &'a [u8], out: &mut Vec<Frame>) -> &'a [u8] {
        loop {
            let need = header_len(&self.head[..self.have]);
            if self.have == need {
                break;
            }
            let take = (need - self.have).min(rest.len());
            self.head[self.have..self.have + take].copy_from_slice(&rest[..take]);
            self.have += take;
            rest = &rest[take..];
            if self.have < need {
                return rest;
            }
            // The first two bytes say what a frame may be; garbage is known here, before
            // a length it claims is believed.
            if self.have == 2 {
                let (first, len7) = (self.head[0], self.head[1] & 0x7f);
                let control = first & 0x08 != 0;
                if first & 0x30 != 0 || (control && (first & 0x80 == 0 || len7 > 125)) {
                    self.broken = true;
                    return rest;
                }
            }
        }
        let head = &self.head[..self.have];
        let masked = head[1] & 0x80 != 0;
        let (length, after) = match head[1] & 0x7f {
            126 => (u64::from(u16::from_be_bytes([head[2], head[3]])), 4),
            127 => (u64::from_be_bytes(head[2..10].try_into().unwrap_or_default()), 10),
            n => (u64::from(n), 2),
        };
        if length >> 63 != 0 {
            self.broken = true;
            return rest;
        }
        self.key = masked.then(|| [head[after], head[after + 1], head[after + 2], head[after + 3]]);
        self.passed = 0;
        self.current = Some(Frame {
            fin: head[0] & 0x80 != 0,
            rsv1: head[0] & 0x40 != 0,
            opcode: head[0] & 0x0f,
            masked,
            length,
            payload: Vec::new(),
            truncated: false,
        });
        if length == 0 {
            self.emit(out);
        }
        rest
    }

    fn emit(&mut self, out: &mut Vec<Frame>) {
        if let Some(mut frame) = self.current.take() {
            frame.truncated = frame.length > frame.payload.len() as u64;
            self.framed += self.have as u64 + frame.length;
            self.have = 0;
            out.push(frame);
        }
    }
}

/// An opcode as the record names it: `text`, `binary`, `continuation`, `close`, `ping`,
/// `pong`, and a reserved one by its number (`0x3`).
pub fn opcode_name(opcode: u8) -> String {
    match opcode {
        0 => "continuation".to_string(),
        1 => "text".to_string(),
        2 => "binary".to_string(),
        8 => "close".to_string(),
        9 => "ping".to_string(),
        10 => "pong".to_string(),
        other => format!("{other:#x}"),
    }
}

fn opcode_of(name: &str) -> Option<u8> {
    match name {
        "continuation" => Some(0),
        "text" => Some(1),
        "binary" => Some(2),
        "close" => Some(8),
        "ping" => Some(9),
        "pong" => Some(10),
        other => u8::from_str_radix(other.strip_prefix("0x")?, 16).ok().filter(|n| *n < 16),
    }
}

/// A frame as its line in `raw/ws/NNNNNN.jsonl`. `t` is when it had passed in full.
pub(crate) fn frame_line(t: &str, from_client: bool, frame: &Frame) -> Value {
    json!({
        "t": t,
        "dir": if from_client { "in" } else { "out" },
        "opcode": opcode_name(frame.opcode),
        "fin": frame.fin,
        "rsv1": frame.rsv1,
        "masked": frame.masked,
        "length": frame.length,
        "payload_b64": BASE64.encode(&frame.payload),
        "truncated": frame.truncated,
    })
}

/// Whether the site's answer to the upgrade agreed to permessage-deflate.
pub fn deflate_negotiated(response_headers: &[Header]) -> bool {
    extensions(response_headers).split([',', ';']).any(|token| token.trim().eq_ignore_ascii_case("permessage-deflate"))
}

/// The `Sec-WebSocket-Extensions` of a head, its lines joined; empty when there are none.
pub(crate) fn extensions(headers: &[Header]) -> String {
    let lines: Vec<String> = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("sec-websocket-extensions"))
        .map(|h| String::from_utf8_lossy(&h.value).trim().to_string())
        .collect();
    lines.join(", ")
}

/// One message: a data frame with its continuations, or a control frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Its place in the connection, counted over both directions by where messages begin.
    pub index: usize,
    pub from_client: bool,
    /// Of its first frame: 1 text, 2 binary, 8 close, 9 ping, 10 pong.
    pub opcode: u8,
    /// When its first frame had passed, as the frames' `t`.
    pub time: String,
    /// When its last frame had passed.
    pub end: String,
    /// The payload bytes on the wire, over all its frames.
    pub length: u64,
    /// The payload: inflated when the message was compressed and that could be undone.
    pub data: Vec<u8>,
    /// `data` is not all of it: a frame was longer than [`WS_RECORD_CAP`], or the message
    /// is more than whoever asked keeps of one message or had room left for ([`Keep`]).
    pub truncated: bool,
    /// `data` is still compressed: it did not inflate (or part of it is missing).
    pub compressed: bool,
}

/// What one direction is in the middle of.
struct Side {
    /// The message whose frames are still coming: its place in the list, and whether it
    /// is compressed.
    open: Option<(usize, bool)>,
    inflater: Decompress,
}

/// Inflates one message of a permessage-deflate stream. The window stays in `inflater` for
/// the next one. `None` when the bytes are not deflate; the bool says the output was cut.
/// At most `keep` bytes of the output are returned; `work` is how much may still be
/// inflated at all, and is counted down by what was made here. When it reaches nothing the
/// message is left where it was: nothing may be inflated after it, since the window is
/// then not what the next message leans on.
fn inflate(inflater: &mut Decompress, data: &[u8], keep: usize, work: &mut usize) -> Option<(Vec<u8>, bool)> {
    // The sender took these four bytes off the end of every message.
    let input = [data, &[0, 0, 0xff, 0xff]].concat();
    let mut out = Vec::new();
    let mut piece = vec![0u8; 32 * 1024];
    let (mut at, mut cut) = (0, false);
    loop {
        let (in_before, out_before) = (inflater.total_in(), inflater.total_out());
        // Never more than may still be made: the last piece is as small as what is left.
        let room = piece.len().min(*work);
        if room == 0 {
            cut = true;
            break;
        }
        let status = inflater.decompress(&input[at..], &mut piece[..room], FlushDecompress::Sync).ok()?;
        let used = (inflater.total_in() - in_before) as usize;
        let made = (inflater.total_out() - out_before) as usize;
        at += used;
        *work -= made;
        // Past what is kept the output is thrown away, but still made: the window must go on.
        let kept = made.min(keep - out.len());
        out.extend_from_slice(&piece[..kept]);
        cut |= kept < made;
        if status == Status::StreamEnd {
            // A block marked as the last: the next message begins a new stream.
            inflater.reset(false);
            break;
        }
        if (at == input.len() && made < room) || (used == 0 && made == 0) {
            break;
        }
    }
    Some((out, cut))
}

/// The messages in the lines of a `raw/ws/NNNNNN.jsonl`, in the order they began. Fragments
/// are joined; with `deflate` (the upgrade agreed to permessage-deflate) compressed
/// messages are inflated, each direction with a window that lasts from message to message.
/// A message that does not inflate is returned as it was, with `compressed: true`. Lines
/// that are not frames are passed over.
///
/// `keep` bounds what comes back and the work done for it ([`Keep`]): a message of which
/// not everything is kept is `truncated`, with its real `length`.
pub fn messages(lines: &[Value], deflate: bool, keep: Keep) -> Vec<Message> {
    let mut out: Vec<Message> = Vec::new();
    // What may still be kept of all messages, and what may still be inflated.
    let (mut room, mut work) = (keep.total, keep.inflate);
    // Cuts the data of the message at `at`, which is complete, to what may be kept.
    let settle = |message: &mut Message, room: &mut usize| {
        let fits = keep.each.min(*room);
        if message.data.len() > fits {
            message.data.truncate(fits);
            message.data.shrink_to_fit();
            message.truncated = true;
        }
        *room -= message.data.len();
    };
    let mut sides = [true, false].map(|_| Side { open: None, inflater: Decompress::new(false) });
    for line in lines {
        let from_client = match line["dir"].as_str() {
            Some("in") => true,
            Some("out") => false,
            _ => continue,
        };
        let Some(opcode) = line["opcode"].as_str().and_then(opcode_of) else { continue };
        let Some(payload) = line["payload_b64"].as_str().and_then(|text| BASE64.decode(text).ok()) else { continue };
        let time = line["t"].as_str().unwrap_or_default();
        let length = line["length"].as_u64().unwrap_or(payload.len() as u64);
        let truncated = line["truncated"] == true;
        let (fin, rsv1) = (line["fin"] == true, line["rsv1"] == true);
        let side = &mut sides[usize::from(!from_client)];
        let start = |out: &mut Vec<Message>, payload: Vec<u8>| {
            out.push(Message {
                index: out.len(),
                from_client,
                opcode,
                time: time.to_string(),
                end: time.to_string(),
                length,
                data: payload,
                truncated,
                compressed: false,
            });
            out.len() - 1
        };
        // A control frame is a message of its own, also between the fragments of another.
        if opcode >= 8 {
            let at = start(&mut out, payload);
            settle(&mut out[at], &mut room);
            continue;
        }
        let (at, compressed) = match (opcode, side.open) {
            (0, Some((at, compressed))) => {
                let message = &mut out[at];
                // Of a message that is joined from fragments no more is held than a whole
                // one may be: the frames of one message are without number.
                let fits = WS_INFLATE_CAP.saturating_sub(message.data.len()).min(payload.len());
                message.data.extend_from_slice(&payload[..fits]);
                message.truncated |= fits < payload.len();
                message.length += length;
                message.truncated |= truncated;
                message.end = time.to_string();
                (at, compressed)
            }
            // A new message while one is open, or a continuation of nothing: the sender
            // broke the protocol; each is shown as what arrived.
            _ => {
                if let Some((before, compressed)) = side.open.take() {
                    out[before].compressed = compressed;
                    settle(&mut out[before], &mut room);
                }
                (start(&mut out, payload), deflate && rsv1 && opcode != 0)
            }
        };
        side.open = Some((at, compressed));
        if !fin {
            continue;
        }
        side.open = None;
        let message = &mut out[at];
        if !compressed {
            settle(message, &mut room);
            continue;
        }
        // Once nothing more may be inflated, nothing is: a window that missed a message
        // is of no use to the next.
        let inflated = if message.truncated || work == 0 { None } else { inflate(&mut side.inflater, &message.data, keep.each.min(room), &mut work) };
        match inflated {
            Some((data, cut)) => {
                message.data = data;
                message.truncated = cut;
                room -= message.data.len();
            }
            // What follows cannot lean on a window this message never filled.
            None => {
                message.compressed = true;
                side.inflater.reset(false);
                settle(message, &mut room);
            }
        }
    }
    // A compressed message that never ended is the bytes that came, still compressed.
    for side in &sides {
        if let Some((at, compressed)) = side.open {
            out[at].compressed = compressed;
            settle(&mut out[at], &mut room);
        }
    }
    out
}

/// Writes the frames of one upgraded connection as they pass, and the two lines of the
/// index that say it opened and how it ended. A write that fails ends the recording and
/// nothing else: the copy never learns of it.
pub(crate) struct Recorder {
    session: Arc<Session>,
    seq: u64,
    state: Mutex<State>,
}

struct State {
    /// `None` once a write failed (or when the file could not be made).
    file: Option<File>,
    failed: Option<String>,
    taps: [Tap; 2],
    frames: [u64; 2],
    /// Payload bytes of the frames.
    bytes: [u64; 2],
    /// Every byte shown, whether it became part of a frame or not.
    shown: [u64; 2],
    /// The first close frame's code and reason, from whichever side.
    close: Option<(u16, String)>,
    scratch: Vec<Frame>,
}

impl Recorder {
    /// Begins `raw/ws/NNNNNN.jsonl` for `exchange` and writes the `open` line. `None` for
    /// an exchange that is not recorded (it began while recording was off): its frames are
    /// not either.
    pub(crate) fn open(session: &Arc<Session>, exchange: &crate::session::ExchangeWriter, extensions: &str) -> Option<Recorder> {
        if !exchange.recorded() {
            return None;
        }
        let seq = exchange.seq();
        let name = file_name(seq);
        let made = crate::session::private_dir(&session.dir().join("raw/ws"))
            .and_then(|()| OpenOptions::new().append(true).create(true).mode(0o600).open(session.dir().join(&name)));
        let (file, failed) = match made {
            Ok(file) => {
                session.wrote(&name);
                (Some(file), None)
            }
            Err(e) => {
                let what = format!("{name}: {e}");
                session.complain(&what);
                (None, Some(what))
            }
        };
        let _ = session.append(&json!({"kind": "ws", "seq": seq, "event": "open", "extensions": extensions}), false);
        Some(Recorder {
            session: session.clone(),
            seq,
            state: Mutex::new(State {
                file,
                failed,
                taps: [Tap::new(), Tap::new()],
                frames: [0; 2],
                bytes: [0; 2],
                shown: [0; 2],
                close: None,
                scratch: Vec::new(),
            }),
        })
    }

    /// Bytes that were forwarded, from the client or from the site.
    pub(crate) fn passed(&self, from_client: bool, bytes: &[u8]) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = &mut *guard;
        let side = usize::from(!from_client);
        st.shown[side] += bytes.len() as u64;
        let mut frames = std::mem::take(&mut st.scratch);
        st.taps[side].feed(bytes, &mut frames);
        let wrote = !frames.is_empty() && st.file.is_some();
        for frame in frames.drain(..) {
            st.frames[side] += 1;
            st.bytes[side] += frame.length;
            if frame.opcode == 8 && st.close.is_none() {
                // A close frame without a code is, by the RFC, to be read as 1005.
                let code = frame.payload.get(..2).map_or(1005, |c| u16::from_be_bytes([c[0], c[1]]));
                st.close = Some((code, String::from_utf8_lossy(frame.payload.get(2..).unwrap_or_default()).into_owned()));
            }
            let Some(file) = &mut st.file else { continue };
            let mut line = frame_line(&render::index_time(self.session.now()), from_client, &frame).to_string();
            line.push('\n');
            if let Err(e) = file.write_all(line.as_bytes()) {
                let what = format!("{}: {e}", file_name(self.seq));
                self.session.complain(&what);
                st.failed = Some(what);
                st.file = None;
            }
        }
        st.scratch = frames;
        if wrote {
            self.session.wrote(&file_name(self.seq));
        }
    }

    /// What the exchange's note says of the connection after its head.
    pub(crate) fn summary(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut text = format!(
            "{} WebSocket frames from the client and {} from the site are in {}",
            st.frames[0],
            st.frames[1],
            file_name(self.seq)
        );
        for (side, who) in ["the client", "the site"].into_iter().enumerate() {
            let left = st.shown[side] - st.taps[side].framed();
            if st.taps[side].broken() {
                text.push_str(&format!("; the last {left} bytes from {who} were not WebSocket frames and are not recorded"));
            } else if left > 0 {
                text.push_str(&format!("; the last {left} bytes from {who} were not a whole frame and are not recorded"));
            }
        }
        if let Some(failed) = &st.failed {
            text.push_str(&format!("; recording of the frames failed and stopped ({failed}), the connection went on"));
        }
        text
    }

    /// The failed write, if one ended the recording.
    pub(crate) fn failed(&self) -> Option<String> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).failed.clone()
    }
}

impl Drop for Recorder {
    /// The `close` line, however the connection ended: also when the proxy is stopped.
    fn drop(&mut self) {
        let st = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        let (code, reason) = match &st.close {
            Some((code, reason)) => (json!(code), json!(reason)),
            None => (Value::Null, Value::Null),
        };
        let _ = self.session.append(
            &json!({
                "kind": "ws", "seq": self.seq, "event": "close",
                "frames_in": st.frames[0], "frames_out": st.frames[1],
                "bytes_in": st.bytes[0], "bytes_out": st.bytes[1],
                "code": code, "reason": reason,
            }),
            false,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    const TEXT: u8 = 1;
    const BINARY: u8 = 2;
    const CLOSE: u8 = 8;
    const PING: u8 = 9;

    /// One frame as it goes over the wire, with the shortest length field that fits.
    fn wire(fin: bool, rsv1: bool, opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![(u8::from(fin) << 7) | (u8::from(rsv1) << 6) | opcode];
        let masked = if mask.is_some() { 0x80 } else { 0 };
        match payload.len() {
            n if n < 126 => out.push(masked | n as u8),
            n if n < 65536 => {
                out.push(masked | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(masked | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        match mask {
            Some(key) => {
                out.extend_from_slice(&key);
                out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
            }
            None => out.extend_from_slice(payload),
        }
        out
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ seed;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    fn parse(pieces: &[&[u8]]) -> (Vec<Frame>, Tap) {
        let mut tap = Tap::new();
        let mut frames = Vec::new();
        for piece in pieces {
            tap.feed(piece, &mut frames);
        }
        (frames, tap)
    }

    fn facts(f: &Frame) -> (bool, bool, u8, bool, u64, &[u8], bool) {
        (f.fin, f.rsv1, f.opcode, f.masked, f.length, &f.payload, f.truncated)
    }

    #[test]
    fn frames_survive_any_split_of_the_byte_stream() {
        let medium = noise(300, 1);
        let large = noise(70_000, 2);
        let key = [0x37, 0xfa, 0x21, 0x3d];
        let expected: Vec<(bool, bool, u8, bool, u64, &[u8], bool)> = vec![
            (true, false, TEXT, true, 5, b"hello", false),
            (true, false, BINARY, false, 3, b"\x00\xff\x00", false),
            (true, false, PING, true, 0, b"", false),
            (false, true, TEXT, false, 300, &medium, false),
            (true, false, 0, true, 70_000, &large, false),
            (true, false, PING, false, 2, b"hi", false),
            (true, false, BINARY, true, 300, &medium, false),
            (true, false, CLOSE, true, 2, b"\x03\xe8", false),
        ];
        let mut stream = Vec::new();
        let mut big = 0..0;
        for (fin, rsv1, opcode, masked, _, payload, _) in &expected {
            let frame = wire(*fin, *rsv1, *opcode, masked.then_some(key), payload);
            if payload.len() == 70_000 {
                big = stream.len() + frame.len() - 70_000..stream.len() + frame.len();
            }
            stream.extend_from_slice(&frame);
        }
        let same = |frames: &[Frame], how: &str| {
            assert_eq!(frames.len(), expected.len(), "{how}");
            for (got, want) in frames.iter().zip(&expected) {
                assert!(facts(got) == *want, "{how}: opcode {} length {}", got.opcode, got.length);
            }
        };

        let (whole, tap) = parse(&[&stream]);
        same(&whole, "in one piece");
        assert!(!tap.broken());
        assert_eq!(tap.framed(), stream.len() as u64);

        // Every split point but those deep inside the large payload, where one byte is like
        // the next: there every 997th, and all of them near its two ends.
        let mut splits = 0;
        for at in 0..=stream.len() {
            let deep = at > big.start + 32 && at + 32 < big.end;
            if deep && at % 997 != 0 {
                continue;
            }
            let (frames, tap) = parse(&[&stream[..at], &stream[at..]]);
            same(&frames, &format!("split at {at}"));
            assert!(!tap.broken());
            splits += 1;
        }
        assert!(splits > 700, "{splits}");

        let mut tap = Tap::new();
        let mut frames = Vec::new();
        for byte in &stream {
            tap.feed(std::slice::from_ref(byte), &mut frames);
        }
        same(&frames, "one byte at a time");
        assert_eq!(tap.framed(), stream.len() as u64);

        // Half a frame is no frame, and is not counted as one.
        let (frames, tap) = parse(&[&stream[..stream.len() - 1]]);
        assert_eq!(frames.len(), expected.len() - 1);
        assert_eq!(tap.framed(), (stream.len() - 8) as u64);
        assert!(!tap.broken());
    }

    #[test]
    fn oversize_frame_is_forwarded_whole_and_recorded_truncated() {
        const SIZE: usize = 3 << 20;
        let payload = noise(SIZE, 3);
        let mut stream = wire(true, false, BINARY, Some([1, 2, 3, 4]), &payload);
        stream.extend_from_slice(&wire(true, false, TEXT, Some([9, 8, 7, 6]), b"after"));
        let mut tap = Tap::new();
        let mut frames = Vec::new();
        for piece in stream.chunks(32 * 1024) {
            tap.feed(piece, &mut frames);
        }
        assert_eq!(frames.len(), 2);
        let first = &frames[0];
        assert_eq!(first.length, SIZE as u64);
        assert_eq!(first.payload.len(), WS_RECORD_CAP);
        assert!(first.payload == payload[..WS_RECORD_CAP], "the recorded part is the unmasked start of the payload");
        assert!(first.truncated);
        assert!(facts(&frames[1]) == (true, false, TEXT, true, 5, b"after", false));
        assert_eq!(tap.framed(), stream.len() as u64);

        // A frame of exactly the cap is whole.
        let exact = wire(true, false, BINARY, None, &payload[..WS_RECORD_CAP]);
        let (frames, _) = parse(&[&exact]);
        assert_eq!((frames[0].payload.len(), frames[0].truncated), (WS_RECORD_CAP, false));
    }

    #[test]
    fn garbage_stops_the_tap_without_panicking() {
        let good = wire(true, false, TEXT, None, b"fine");
        for bad in [
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],                     // a control opcode without FIN
            &b"\xa1\x05hello"[..],                                // RSV2
            &b"\x91\x05hello"[..],                                // RSV3
            &b"\x89\x7e\x00\x80"[..],                             // a ping longer than 125 bytes
            &b"\x82\x7f\x80\x00\x00\x00\x00\x00\x00\x01"[..],     // a 64-bit length with its top bit set
        ] {
            let mut stream = good.clone();
            stream.extend_from_slice(bad);
            stream.extend_from_slice(&good);
            let (frames, tap) = parse(&[&stream]);
            assert_eq!(frames.len(), 1, "{bad:?}");
            assert!(tap.broken(), "{bad:?}");
            assert_eq!(tap.framed(), good.len() as u64);
            // Split anywhere, the answer is the same.
            for at in 0..stream.len() {
                let (frames, tap) = parse(&[&stream[..at], &stream[at..]]);
                assert_eq!((frames.len(), tap.broken()), (1, true), "{bad:?} split at {at}");
            }
            // And it stays stopped.
            let mut tap = tap;
            let mut more = Vec::new();
            tap.feed(&good, &mut more);
            assert!(more.is_empty() && tap.broken());
        }
        for seed in 0..200 {
            let bytes = noise(4096, seed);
            let mut tap = Tap::new();
            let mut frames = Vec::new();
            for piece in bytes.chunks(1 + (seed as usize % 97)) {
                tap.feed(piece, &mut frames);
            }
            for frame in &frames {
                assert!(frame.payload.len() as u64 <= frame.length);
            }
        }
    }

    /// What permessage-deflate puts in a message: a sync-flushed deflate block without its
    /// last four bytes, from a compressor that keeps its window between messages.
    fn deflated(compress: &mut Compress, text: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(text.len() + 64);
        compress.compress_vec(text, &mut out, FlushCompress::Sync).unwrap();
        assert!(out.ends_with(&[0, 0, 0xff, 0xff]));
        out.truncate(out.len() - 4);
        out
    }

    fn lines(frames: &[(bool, Vec<u8>)]) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        for (i, (from_client, bytes)) in frames.iter().enumerate() {
            let (parsed, tap) = parse(&[bytes]);
            assert_eq!((parsed.len(), tap.broken()), (1, false));
            out.push(frame_line(&format!("2026-11-30T10:00:00.{i:03}Z"), *from_client, &parsed[0]));
        }
        out
    }

    #[test]
    fn fragments_join_and_deflate_inflates_with_context_takeover() {
        let first = b"{\"type\":\"subscribe\",\"channel\":\"orders\",\"token\":\"0123456789abcdef\"}".to_vec();
        let second = b"{\"type\":\"subscribe\",\"channel\":\"trades\",\"token\":\"0123456789abcdef\"}".to_vec();
        let from_site = b"{\"ok\":true,\"ok\":true,\"ok\":true}".to_vec();
        let (mut client, mut site) = (Compress::new(Compression::default(), false), Compress::new(Compression::default(), false));
        let one = deflated(&mut client, &first);
        let two = deflated(&mut client, &second);
        let answer = deflated(&mut site, &from_site);
        assert!(two.len() < one.len(), "the second message leans on the first's window: {} and {} bytes", two.len(), one.len());
        let (a, rest) = one.split_at(7);
        let (b, c) = rest.split_at(11);
        let key = Some([5, 6, 7, 8]);
        let recorded = lines(&[
            (true, wire(false, true, TEXT, key, a)),
            (true, wire(true, false, PING, key, b"p")),
            (false, wire(true, true, TEXT, None, &answer)),
            (true, wire(false, false, 0, key, b)),
            (true, wire(true, false, 0, key, c)),
            (true, wire(true, true, TEXT, key, &two)),
            (false, wire(true, false, BINARY, None, b"\x00\x01")),
            (true, wire(true, false, CLOSE, key, b"\x03\xe8bye")),
        ]);

        let got = messages(&recorded, true, Keep::VIEW);
        let seen: Vec<(usize, bool, u8, &[u8], bool, bool)> = got.iter().map(|m| (m.index, m.from_client, m.opcode, &m.data[..], m.truncated, m.compressed)).collect();
        let want: Vec<(usize, bool, u8, &[u8], bool, bool)> = vec![
            (0, true, TEXT, &first, false, false),
            (1, true, PING, b"p", false, false),
            (2, false, TEXT, &from_site, false, false),
            (3, true, TEXT, &second, false, false),
            (4, false, BINARY, b"\x00\x01", false, false),
            (5, true, CLOSE, b"\x03\xe8bye", false, false),
        ];
        assert!(seen == want, "{:?}", got.iter().map(|m| (m.index, m.from_client, m.opcode, String::from_utf8_lossy(&m.data).into_owned(), m.compressed)).collect::<Vec<_>>());
        // A message begins with its first frame and ends with its last; its length is what
        // went over the wire.
        assert_eq!((got[0].time.as_str(), got[0].end.as_str()), ("2026-11-30T10:00:00.000Z", "2026-11-30T10:00:00.004Z"));
        assert_eq!(got[0].length, one.len() as u64);
        assert_eq!((got[3].time.as_str(), got[3].end.as_str()), ("2026-11-30T10:00:00.005Z", "2026-11-30T10:00:00.005Z"));

        // The second message alone does not give its text: it needs the first's window.
        let alone = messages(&recorded[5..6], true, Keep::VIEW);
        assert_eq!(alone.len(), 1);
        assert!(alone[0].data != second);

        // Without the extension nothing is inflated: RSV1 then means nothing known.
        let plain = messages(&recorded, false, Keep::VIEW);
        assert!(plain[0].data == one && !plain[0].compressed);
    }

    #[test]
    fn a_message_that_does_not_inflate_is_kept_raw() {
        let mut client = Compress::new(Compression::default(), false);
        let good = deflated(&mut client, b"before before before");
        // A deflate block of the reserved type.
        let bad = b"\x07\x00\x00junk".to_vec();
        let mut fresh = Compress::new(Compression::default(), false);
        let after = deflated(&mut fresh, b"after after after");
        let mut cut = Frame { fin: true, rsv1: true, opcode: BINARY, masked: true, length: 5_000_000, payload: vec![0x55; 16], truncated: true };
        let mut recorded = lines(&[
            (true, wire(true, true, TEXT, None, &good)),
            (true, wire(true, true, TEXT, None, &bad)),
            (true, wire(true, true, TEXT, None, &after)),
        ]);
        recorded.push(frame_line("2026-11-30T10:00:01.000Z", true, &cut));
        cut.payload.clear();
        let got = messages(&recorded, true, Keep::VIEW);
        assert_eq!(got.len(), 4);
        assert!(got[0].data == b"before before before" && !got[0].compressed);
        assert!(got[1].data == bad && got[1].compressed && !got[1].truncated);
        // The next one starts from an empty window, which is all it needs here.
        assert!(got[2].data == b"after after after" && !got[2].compressed);
        // Part of a compressed message cannot be inflated.
        assert!(got[3].data == vec![0x55; 16] && got[3].compressed && got[3].truncated);
        assert_eq!(got[3].length, 5_000_000);

        // Lines that are not frames are passed over.
        assert!(messages(&[serde_json::json!({"dir": "in"}), serde_json::json!(7)], true, Keep::VIEW).is_empty());
    }

    /// The reviewer's bomb: each message is 16 MiB of zeros, about 16 KiB on the wire.
    fn bomb(count: usize) -> (Vec<serde_json::Value>, u64) {
        let mut compress = Compress::new(Compression::best(), false);
        let one = deflated(&mut compress, &vec![0u8; 16 << 20]);
        assert!(one.len() < 64 * 1024, "{} bytes", one.len());
        let line = frame_line("2026-11-30T10:00:00.000Z", false, &Frame { fin: true, rsv1: true, opcode: TEXT, masked: false, length: one.len() as u64, payload: one.clone(), truncated: false });
        (vec![line; count], one.len() as u64)
    }

    #[test]
    fn what_is_kept_of_all_messages_together_has_a_limit() {
        // 300 messages: 5 MB on the wire, 4.8 GB inflated.
        let (recorded, on_the_wire) = bomb(300);
        let began = std::time::Instant::now();
        let got = messages(&recorded, true, Keep::VIEW);
        let kept: usize = got.iter().map(|m| m.data.len()).sum();
        assert_eq!(got.len(), 300);
        assert!(got.iter().all(|m| m.length == on_the_wire), "every message says how long it was on the wire");
        assert!(kept <= Keep::VIEW.total, "{} MiB are kept of {} messages that were {} KiB on the wire", kept >> 20, got.len(), 300 * on_the_wire / 1024);
        // The first is whole; the second is what still fitted; the third and fourth were
        // inflated and not kept; after that nothing is inflated any more.
        assert!(got[0].data.len() == 16 << 20 && !got[0].truncated && !got[0].compressed);
        assert!(got[1].data.len() == 16 << 20 && !got[1].truncated);
        assert!(got[2].data.is_empty() && got[2].truncated && !got[2].compressed);
        assert!(got[3].data.is_empty() && got[3].truncated && !got[3].compressed);
        for m in &got[4..] {
            assert!(m.data.is_empty() && m.truncated && m.compressed, "#{}: {} bytes, truncated {}, compressed {}", m.index, m.data.len(), m.truncated, m.compressed);
        }
        assert!(began.elapsed() < std::time::Duration::from_secs(20), "{:?}: the rest was inflated all the same", began.elapsed());

        // Whoever only shows the beginning of each message keeps no more than that.
        let few = Keep { each: 4096, total: 256 * 1024, inflate: 64 << 20 };
        let got = messages(&recorded, true, few);
        assert_eq!(got.len(), 300);
        assert!(got.iter().all(|m| m.data.len() <= 4096 && m.truncated && m.length == on_the_wire));
        // Four are inflated before the work is used up; the rest are as recorded, cut.
        assert!(got[..4].iter().all(|m| m.data == vec![0u8; 4096] && !m.compressed));
        assert!(got[4..].iter().all(|m| m.compressed));
        assert_eq!(got.iter().map(|m| m.data.len()).sum::<usize>(), few.total, "what is kept stops at the total");

        // What is not compressed counts the same: two megabytes each, three of them fit.
        let plain: Vec<_> = (0..5).map(|_| frame_line("2026-11-30T10:00:00.000Z", true, &Frame { fin: true, rsv1: false, opcode: BINARY, masked: true, length: 1 << 20, payload: vec![7; 1 << 20], truncated: false })).collect();
        let got = messages(&plain, true, Keep { each: 1 << 20, total: (3 << 20) + 5, inflate: 0 });
        assert_eq!(got.iter().map(|m| (m.data.len(), m.truncated)).collect::<Vec<_>>(), [(1 << 20, false), (1 << 20, false), (1 << 20, false), (5, true), (0, true)]);
        assert!(got.iter().all(|m| m.length == 1 << 20 && !m.compressed));

        // And a message of many fragments is not joined without end.
        let piece = vec![1u8; 1 << 20];
        let mut fragments = vec![frame_line("2026-11-30T10:00:00.000Z", true, &Frame { fin: false, rsv1: false, opcode: BINARY, masked: true, length: 1 << 20, payload: piece.clone(), truncated: false })];
        fragments.extend((0..40).map(|_| frame_line("2026-11-30T10:00:00.000Z", true, &Frame { fin: false, rsv1: false, opcode: 0, masked: true, length: 1 << 20, payload: piece.clone(), truncated: false })));
        let got = messages(&fragments, false, Keep::VIEW);
        assert_eq!((got.len(), got[0].data.len(), got[0].truncated, got[0].length), (1, WS_INFLATE_CAP, true, 41 << 20));
    }
}
