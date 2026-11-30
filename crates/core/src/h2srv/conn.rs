//! One HTTP/2 connection from a client: its streams, flow control both ways, and the
//! limits on what a client may make the proxy hold or do.
//!
//! [`Connection::accept`] is what moves everything: while it waits for the next request it
//! reads frames, answers them and writes what the streams have queued. A caller that has
//! something else to wait for between two requests waits with
//! [`Connection::while_driving`], which does the same. The handles of a
//! request ([`RecvBody`], [`Respond`]) live in other tasks; they share the streams' state
//! with the connection behind a mutex and wake it when they have left it something to do.
//!
//! Memory is bounded by construction, whatever the client does:
//! - a request body is held up to the stream's window ([`RECV_STREAM_WINDOW`]), all bodies
//!   together up to the connection's ([`RECV_CONN_WINDOW`]); window is given back only as
//!   the bodies are taken;
//! - a header block is held up to [`MAX_HEADER_BLOCK`] bytes and at most
//!   `frame::MAX_CONTINUATIONS` frames, its fields up to [`MAX_HEADER_LIST`];
//! - frames that must be answered (PING, SETTINGS, frames that reset a stream) are owed up
//!   to [`MAX_PENDING_CONTROL`] answers that have not left for the client;
//! - streams the client opens and resets come out of a budget ([`RST_BURST`]);
//! - responses are written from at most one piece per stream into a buffer that is filled
//!   to [`WRITE_HIGH_WATER`].
//!
//! Beyond a limit the connection ends with GOAWAY.
//!
//! Time is bounded where the caller says so ([`Connection::timeouts`]): a connection
//! without an open stream is said goodbye to (GOAWAY with NO_ERROR) after the idle time, and
//! a header block that was begun and is not finished after the head time ends the
//! connection as a protocol error. A stream that is open is never timed here: how long a
//! site may take to answer, or a body to pass, is not this layer's to say.

use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};

use super::frame::{self, Decoded, Error, Frame, code, setting};
use super::{ClientH2, Detail, Dir, FrameEvent, FrameLog, hpack};
use crate::http1::Header;
use crate::listener::Io;

/// How much of one request body the client may send before it is taken (our
/// SETTINGS_INITIAL_WINDOW_SIZE), and so the most of it that is held.
pub(crate) const RECV_STREAM_WINDOW: u32 = 256 * 1024;
/// The same for all streams of a connection together.
pub(crate) const RECV_CONN_WINDOW: u32 = 1024 * 1024;
/// The most bytes one header block may have on the wire, over HEADERS and its CONTINUATIONs.
pub(crate) const MAX_HEADER_BLOCK: usize = 256 * 1024;
/// The most a header block may decode to (our SETTINGS_MAX_HEADER_LIST_SIZE): names, values
/// and 32 bytes per field.
pub(crate) const MAX_HEADER_LIST: usize = 256 * 1024;
/// SETTINGS_HEADER_TABLE_SIZE: the default, which is what a client assumes from the start.
const HEADER_TABLE_SIZE: usize = 4096;
/// How many answers the client may leave untaken (PING and SETTINGS acknowledgements,
/// RST_STREAM for what it should not have sent) before the connection is ended.
pub(crate) const MAX_PENDING_CONTROL: usize = 10_000;
/// How many streams a client may open and reset (or have refused) in one go, and how fast
/// that budget comes back. Opening and resetting costs the client nothing and the proxy a
/// request to the site ("rapid reset").
pub(crate) const RST_BURST: u32 = 1000;
pub(crate) const RST_PER_SECOND: u32 = 33;
/// How many PRIORITY frames are kept for [`ClientH2`].
const MAX_PRIORITIES_KEPT: usize = 64;
/// How many streams that we ended before the client had (or refused, or rejected as no
/// request) are remembered, so that what the client still sends for them is let pass.
const LINGERING_STREAMS: usize = 64;
/// The write buffer takes more from the streams only below this.
const WRITE_HIGH_WATER: usize = 64 * 1024;
/// The largest DATA or HEADERS payload we send, whatever more the client would take.
const MAX_SEND_FRAME: usize = 16_384;
/// How much is read from the client at once.
const READ_CHUNK: usize = 16 * 1024;
/// How long a GOAWAY may take to leave before the connection is closed regardless.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(5);
/// How many rounds of reading and writing one poll does before it lets other tasks run.
const ROUNDS_PER_POLL: usize = 32;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DEFAULT_WINDOW: i64 = 65_535;

pub(crate) fn code_name(code: u32) -> &'static str {
    match code {
        0x0 => "NO_ERROR",
        0x1 => "PROTOCOL_ERROR",
        0x2 => "INTERNAL_ERROR",
        0x3 => "FLOW_CONTROL_ERROR",
        0x4 => "SETTINGS_TIMEOUT",
        0x5 => "STREAM_CLOSED",
        0x6 => "FRAME_SIZE_ERROR",
        0x7 => "REFUSED_STREAM",
        0x8 => "CANCEL",
        0x9 => "COMPRESSION_ERROR",
        0xa => "CONNECT_ERROR",
        0xb => "ENHANCE_YOUR_CALM",
        0xc => "INADEQUATE_SECURITY",
        0xd => "HTTP_1_1_REQUIRED",
        _ => "an unknown error code",
    }
}

/// How a stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closed {
    /// Both sides sent END_STREAM.
    Done,
    ByPeer(u32),
    ByUs(u32),
    /// The connection is over.
    Gone,
}

impl Closed {
    fn error(self) -> io::Error {
        match self {
            Closed::Done => io::Error::new(io::ErrorKind::BrokenPipe, "the stream has ended"),
            Closed::ByPeer(code) => {
                io::Error::new(io::ErrorKind::ConnectionReset, format!("the client reset the stream ({})", code_name(code)))
            }
            Closed::ByUs(code) => io::Error::new(io::ErrorKind::ConnectionAborted, format!("the stream was reset ({})", code_name(code))),
            Closed::Gone => io::Error::new(io::ErrorKind::ConnectionAborted, "the client's connection ended"),
        }
    }
}

enum SendItem {
    Head { fields: Vec<Header>, end_stream: bool },
    Data { data: Bytes, end_stream: bool },
}

struct Stream {
    // What comes from the client.
    recv: VecDeque<Bytes>,
    recv_buffered: usize,
    /// Nobody takes the body for now ([`RecvBody::park`]): what is buffered of it, and
    /// what still comes, is not counted against the connection's window.
    parked: bool,
    /// How much of what is buffered has had its share of the connection's window given
    /// back already (while the stream was parked).
    conn_given: usize,
    /// What the client may still send.
    recv_window: i64,
    /// What was taken of the body and not yet given back as window.
    recv_unacked: u32,
    trailers: Option<Vec<Header>>,
    /// END_STREAM has come.
    remote_done: bool,
    /// The stream ended with body that had not been taken, or before the body had.
    recv_lost: bool,
    recv_waker: Option<Waker>,
    body_alive: bool,
    // What goes to the client.
    send_window: i64,
    send_q: VecDeque<SendItem>,
    in_sendable: bool,
    /// END_STREAM is queued: nothing more may be.
    end_queued: bool,
    /// END_STREAM is written.
    local_done: bool,
    /// The stream ended with something queued that was never written.
    send_lost: bool,
    send_waker: Option<Waker>,
    respond_alive: bool,
    closed: Option<Closed>,
}

impl Stream {
    fn wake(&mut self) {
        for waker in [self.recv_waker.take(), self.send_waker.take()].into_iter().flatten() {
            waker.wake();
        }
    }
}

/// What the connection and the handles of its streams share.
struct State {
    streams: HashMap<u32, Stream>,
    /// Streams with something to write, in turn.
    sendable: VecDeque<u32>,
    /// Frames to write before any stream's: RST_STREAM, WINDOW_UPDATE, acknowledgements;
    /// with each whether it is an answer the client made us owe it.
    control: VecDeque<(Frame, bool)>,
    /// What the client may still send on the whole connection.
    conn_recv_window: i64,
    conn_unacked: u32,
    /// Streams that count against the cap: open or half closed.
    active: u32,
    /// Streams we ended before the client had, the oldest first.
    lingering: VecDeque<u32>,
    driver: Option<Waker>,
    /// The connection is over: nothing is queued any more.
    over: bool,
}

type Shared = Arc<Mutex<State>>;

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

impl State {
    fn wake_driver(&self) {
        if let Some(waker) = &self.driver {
            waker.wake_by_ref();
        }
    }

    fn control(&mut self, frame: Frame) {
        if !self.over {
            self.control.push_back((frame, false));
            self.wake_driver();
        }
    }

    /// Gives `n` bytes of the connection's window back, once enough have come together.
    fn release_conn(&mut self, n: usize) {
        self.conn_unacked = self.conn_unacked.saturating_add(n as u32);
        if self.conn_unacked >= RECV_CONN_WINDOW / 2 {
            let increment = std::mem::take(&mut self.conn_unacked);
            self.conn_recv_window += i64::from(increment);
            self.control(Frame::WindowUpdate { stream: 0, increment });
        }
    }

    /// The same for a stream that is still receiving.
    fn release_stream(&mut self, id: u32, n: usize) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        if s.closed.is_some() || s.remote_done {
            return;
        }
        s.recv_unacked = s.recv_unacked.saturating_add(n as u32);
        if s.recv_unacked >= RECV_STREAM_WINDOW / 2 {
            let increment = std::mem::take(&mut s.recv_unacked);
            s.recv_window += i64::from(increment);
            self.control(Frame::WindowUpdate { stream: id, increment });
        }
    }

    fn mark_sendable(&mut self, id: u32) {
        if let Some(s) = self.streams.get_mut(&id)
            && s.closed.is_none()
            && !s.in_sendable
            && !s.send_q.is_empty()
        {
            s.in_sendable = true;
            self.sendable.push_back(id);
        }
    }

    /// After the client's windows grew: every stream that waits may try again.
    fn requeue(&mut self) {
        let waiting: Vec<u32> =
            self.streams.iter().filter(|(_, s)| s.closed.is_none() && !s.in_sendable && !s.send_q.is_empty()).map(|(id, _)| *id).collect();
        for id in waiting {
            self.mark_sendable(id);
        }
    }

    fn remove_if_unused(&mut self, id: u32) {
        if self.streams.get(&id).is_some_and(|s| s.closed.is_some() && !s.body_alive && !s.respond_alive) {
            self.streams.remove(&id);
        }
    }

    /// Ends a stream that had not ended. What was buffered either way is let go of, but for
    /// one thing: a stream that ended as it should (both sides sent END_STREAM) keeps the
    /// request body that has come and was not taken yet. It is whole, and [`RecvBody`]
    /// still gives it out; its share of the connection's window stays taken until then (or
    /// until the body is dropped), so what is held stays within that window.
    fn close(&mut self, id: u32, why: Closed) -> bool {
        let Some(s) = self.streams.get_mut(&id) else { return false };
        if s.closed.is_some() {
            return false;
        }
        s.closed = Some(why);
        let mut buffered = 0;
        if why != Closed::Done {
            // Less what was given back to the connection already, while it was parked.
            let held = std::mem::take(&mut s.recv_buffered);
            buffered = held - std::mem::take(&mut s.conn_given);
            s.recv.clear();
            s.recv_lost |= held > 0 || !s.remote_done;
            s.send_lost |= !s.send_q.is_empty();
        }
        s.send_q.clear();
        let linger = !s.remote_done && matches!(why, Closed::ByUs(_));
        s.wake();
        self.active = self.active.saturating_sub(1);
        self.remove_if_unused(id);
        if linger {
            self.linger(id);
        }
        if !self.over {
            self.release_conn(buffered);
        }
        true
    }

    /// Remembers a stream that we ended (or never let begin) while the client may still be
    /// sending on it: what it sends for it is let pass.
    fn linger(&mut self, id: u32) {
        if self.lingering.len() >= LINGERING_STREAMS {
            self.lingering.pop_front();
        }
        self.lingering.push_back(id);
    }

    /// Ends a stream from our side and tells the client.
    fn reset(&mut self, id: u32, code: u32) {
        if self.close(id, Closed::ByUs(code)) {
            self.control(Frame::RstStream { stream: id, code });
        }
    }
}

/// A request as the client sent it, and the two ends of its stream.
pub(crate) struct Request {
    pub stream: u32,
    /// The fields of the HEADERS block, exactly: the pseudo-headers first, in the client's
    /// order, then the rest in the client's order, duplicates where it sent them.
    pub headers: Vec<Header>,
    /// What the client told about itself, as known at this request.
    pub client: Arc<ClientH2>,
    pub body: RecvBody,
    pub respond: Respond,
}

/// The request body. Dropping it lets go of what the client still sends.
pub(crate) struct RecvBody {
    shared: Shared,
    id: u32,
}

impl RecvBody {
    /// The next piece of the body; `None` at its end, after which [`RecvBody::trailers`]
    /// has what followed it. Taking a piece is what gives the client window to send more.
    /// An error when the client reset the stream or went away before the end.
    pub(crate) async fn data(&mut self) -> Option<io::Result<Bytes>> {
        poll_fn(|cx| {
            let mut st = lock(&self.shared);
            let Some(s) = st.streams.get_mut(&self.id) else { return Poll::Ready(Some(Err(Closed::Gone.error()))) };
            if let Some(piece) = s.recv.pop_front() {
                s.recv_buffered -= piece.len();
                // What was given back to the connection while parked is not given twice.
                let given = s.conn_given.min(piece.len());
                s.conn_given -= given;
                st.release_stream(self.id, piece.len());
                st.release_conn(piece.len() - given);
                return Poll::Ready(Some(Ok(piece)));
            }
            if s.recv_lost {
                return Poll::Ready(Some(Err(s.closed.unwrap_or(Closed::Gone).error())));
            }
            if s.remote_done {
                return Poll::Ready(None);
            }
            s.recv_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Says that nobody takes the body for a while (`true`: the exchange is held at a
    /// breakpoint), or that it is taken again. While a body is parked, what is buffered
    /// of it and what the client still sends for it — at most the stream's own window —
    /// has its share of the connection's window given back at once: a stream that waits
    /// does not stall the others of its connection. The stream's own window is given back
    /// only as the body is taken, as ever, so that what waits here stays bounded.
    pub(crate) fn park(&mut self, parked: bool) {
        let mut st = lock(&self.shared);
        let Some(s) = st.streams.get_mut(&self.id) else { return };
        s.parked = parked;
        if parked && s.closed.is_none() {
            let owed = s.recv_buffered - s.conn_given;
            s.conn_given = s.recv_buffered;
            if !st.over {
                st.release_conn(owed);
            }
        }
    }

    /// The fields the client sent after the body, once `data` has returned `None`.
    pub(crate) fn trailers(&mut self) -> Vec<Header> {
        lock(&self.shared).streams.get_mut(&self.id).and_then(|s| s.trailers.take()).unwrap_or_default()
    }

    /// Whether the client has ended the request and all of it has come, taken or not:
    /// [`RecvBody::data`] then gives what is left of it without waiting.
    pub(crate) fn is_received(&self) -> bool {
        lock(&self.shared).streams.get(&self.id).is_some_and(|s| s.remote_done && !s.recv_lost)
    }

    /// Whether the client has ended the request and all of it has been taken.
    pub(crate) fn is_end_stream(&self) -> bool {
        lock(&self.shared).streams.get(&self.id).is_some_and(|s| s.remote_done && s.recv.is_empty() && !s.recv_lost)
    }
}

impl Drop for RecvBody {
    fn drop(&mut self) {
        let mut st = lock(&self.shared);
        let Some(s) = st.streams.get_mut(&self.id) else { return };
        s.body_alive = false;
        s.recv_waker = None;
        let buffered = std::mem::take(&mut s.recv_buffered);
        let given = std::mem::take(&mut s.conn_given);
        s.parked = false;
        s.recv.clear();
        let receiving = s.closed.is_none() && !s.remote_done;
        let answered = s.local_done;
        if receiving && answered {
            // The response is out and nobody wants the rest of the request.
            st.reset(self.id, code::NO_ERROR);
        } else if receiving {
            // Until the response is: what comes is let pass, so the client is not held up.
            st.release_stream(self.id, buffered);
        }
        if !st.over {
            st.release_conn(buffered - given);
        }
        st.remove_if_unused(self.id);
    }
}

/// The response. Dropping it before the response has ended resets the stream.
pub(crate) struct Respond {
    shared: Shared,
    id: u32,
}

/// Whether a field can go to a client over HTTP/2 as it is: a lower-case name of visible
/// characters, a value without line breaks.
pub(crate) fn field_ok(name: &[u8], value: &[u8]) -> bool {
    let name = name.strip_prefix(b":").unwrap_or(name);
    !name.is_empty()
        && name.iter().all(|b| (0x21..0x7f).contains(b) && !b.is_ascii_uppercase() && *b != b':')
        && !value.iter().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

impl Respond {
    fn queue(&mut self, item: SendItem, ends: bool) -> io::Result<()> {
        let mut st = lock(&self.shared);
        let Some(s) = st.streams.get_mut(&self.id) else { return Err(Closed::Gone.error()) };
        if let Some(closed) = s.closed {
            return Err(closed.error());
        }
        if s.end_queued {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the response has already ended"));
        }
        s.send_q.push_back(item);
        s.end_queued = ends;
        st.mark_sendable(self.id);
        st.wake_driver();
        Ok(())
    }

    fn fields(first: Option<Header>, rest: Vec<Header>) -> io::Result<Vec<Header>> {
        if let Some(bad) = rest.iter().find(|h| h.name.starts_with(':') || !field_ok(h.name.as_bytes(), &h.value)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("the field {:?} cannot be sent over HTTP/2", bad.name)));
        }
        Ok(first.into_iter().chain(rest).collect())
    }

    /// Queues the response head: `:status` and then `headers` in their order.
    pub(crate) fn send_head(&mut self, status: u16, headers: Vec<Header>, end_stream: bool) -> io::Result<()> {
        let status = Header::new(":status", status.to_string().as_bytes());
        self.queue(SendItem::Head { fields: Respond::fields(Some(status), headers)?, end_stream }, end_stream)
    }

    /// Queues a piece of the body. It leaves as the client's windows allow: wait for
    /// [`Respond::sent`] before queueing the next, or the pieces pile up here.
    pub(crate) fn send_data(&mut self, data: Bytes, end_stream: bool) -> io::Result<()> {
        self.queue(SendItem::Data { data, end_stream }, end_stream)
    }

    /// Queues the fields that end the response.
    pub(crate) fn send_trailers(&mut self, trailers: Vec<Header>) -> io::Result<()> {
        self.queue(SendItem::Head { fields: Respond::fields(None, trailers)?, end_stream: true }, true)
    }

    /// Waits until everything queued has been written. An error when the stream ended with
    /// some of it unwritten: the client reset it, or is gone.
    pub(crate) async fn sent(&self) -> io::Result<()> {
        poll_fn(|cx| {
            let mut st = lock(&self.shared);
            let Some(s) = st.streams.get_mut(&self.id) else { return Poll::Ready(Err(Closed::Gone.error())) };
            if s.send_lost {
                return Poll::Ready(Err(s.closed.unwrap_or(Closed::Gone).error()));
            }
            if s.send_q.is_empty() {
                return Poll::Ready(Ok(()));
            }
            s.send_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Waits until the stream is ended otherwise than by its response ending: the client
    /// reset it, its connection is gone, or the stream was reset from here. Returns why.
    pub(crate) async fn cancelled(&self) -> io::Error {
        poll_fn(|cx| {
            let mut st = lock(&self.shared);
            let Some(s) = st.streams.get_mut(&self.id) else { return Poll::Ready(Closed::Gone.error()) };
            match s.closed {
                Some(closed) if closed != Closed::Done => Poll::Ready(closed.error()),
                _ => {
                    s.send_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Ends the stream with RST_STREAM and `code`, whatever was queued.
    pub(crate) fn reset(&mut self, code: u32) {
        lock(&self.shared).reset(self.id, code);
    }
}

impl Drop for Respond {
    fn drop(&mut self) {
        let mut st = lock(&self.shared);
        let Some(s) = st.streams.get_mut(&self.id) else { return };
        s.respond_alive = false;
        s.send_waker = None;
        if s.closed.is_none() && !s.end_queued {
            st.reset(self.id, code::CANCEL);
        }
        st.remove_if_unused(self.id);
    }
}

/// Whether a header block's fields are a request (RFC 9113 section 8.3.1), or why not.
/// What is left to the site to judge is left to it; what would be dangerous to pass on
/// (a line break in a value, a path that is none) is refused here.
fn check_request(fields: &[(Bytes, Bytes)]) -> Result<(), &'static str> {
    let mut regular = false;
    let (mut method, mut scheme, mut path, mut authority) = (None, None, None, None);
    for (name, value) in fields {
        if !field_ok(name, value) {
            return Err("a field name with upper case or other characters than a name has, or a value with a line break");
        }
        if name.first() != Some(&b':') {
            regular = true;
            continue;
        }
        if regular {
            return Err("a pseudo-header after a regular header");
        }
        let slot = match &name[..] {
            b":method" => &mut method,
            b":scheme" => &mut scheme,
            b":path" => &mut path,
            b":authority" => &mut authority,
            _ => return Err("a pseudo-header that a request does not have"),
        };
        if slot.replace(value).is_some() {
            return Err("a pseudo-header twice");
        }
    }
    let Some(method) = method.filter(|m| !m.is_empty()) else { return Err("a request without :method") };
    if &method[..] != b"CONNECT" {
        let scheme = scheme.ok_or("a request without :scheme")?;
        if scheme.is_empty() || !scheme.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
            return Err("a :scheme that is none");
        }
        let path = path.ok_or("a request without :path")?;
        if !(path.starts_with(b"/") || &path[..] == b"*") {
            return Err("a :path that is neither a path nor *");
        }
    }
    if authority.is_some_and(|a| a.iter().any(|b| *b <= 0x20 || *b == 0x7f || b"/@?#\\".contains(b))) {
        return Err("an :authority with more in it than a host and a port");
    }
    Ok(())
}

fn detail_of(frame: &Frame) -> Detail {
    match frame {
        Frame::Data { end_stream, .. } => Detail::Data { end_stream: *end_stream },
        Frame::Headers { priority, end_stream, .. } => Detail::Headers { fields: Vec::new(), priority: *priority, end_stream: *end_stream },
        Frame::Priority { priority, .. } => Detail::Priority(*priority),
        Frame::RstStream { code, .. } => Detail::RstStream { code: *code },
        Frame::Settings { ack, values } => Detail::Settings { ack: *ack, values: values.clone() },
        Frame::PushPromise { .. } => Detail::PushPromise,
        Frame::Ping { ack, opaque } => Detail::Ping { ack: *ack, opaque: *opaque },
        Frame::GoAway { last_stream, code, debug } => Detail::GoAway { last_stream: *last_stream, code: *code, debug: debug.to_vec() },
        Frame::WindowUpdate { increment, .. } => Detail::WindowUpdate { increment: *increment },
        Frame::Continuation { .. } => Detail::Continuation,
        Frame::Unknown { .. } => Detail::Unknown,
    }
}

/// The HEADERS frame of a block that is not whole yet, and the CONTINUATIONs after it:
/// they are reported together once the block's fields are known.
struct Held {
    head: FrameEvent,
    rest: Vec<FrameEvent>,
}

/// The connection is being ended: what is written goes out, then it is closed.
struct Ending {
    /// What `accept` reports when it is: `None` for an ending that is no error.
    error: Option<io::Error>,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

pub(crate) struct Connection<IO> {
    io: IO,
    shared: Shared,
    log: Option<Arc<dyn FrameLog>>,
    /// Events of frames handled while the streams' state was locked, reported after.
    events: Vec<FrameEvent>,
    rbuf: BytesMut,
    scratch: Box<[u8]>,
    wbuf: BytesMut,
    need_flush: bool,
    decoder: frame::Decoder,
    hpack_in: hpack::Decoder,
    hpack_out: hpack::Encoder,
    held: Option<Held>,
    max_streams: u32,
    /// The highest stream the client has opened.
    last_stream: u32,
    /// The client's SETTINGS_INITIAL_WINDOW_SIZE and (capped) SETTINGS_MAX_FRAME_SIZE.
    peer_initial_window: i64,
    peer_max_frame: usize,
    /// What we may still send on the whole connection. Below zero is not possible here;
    /// a stream's window can be, after the client lowered its initial window.
    conn_send_window: i64,
    client: Arc<ClientH2>,
    settings_seen: bool,
    /// The first request has come: `client` is complete.
    described: bool,
    /// Requests read and not yet returned by `accept`.
    ready: VecDeque<Request>,
    /// Requests that came during [`Connection::while_driving`], and the error the
    /// connection ended with in that time: `accept` returns them first.
    early: VecDeque<Request>,
    early_error: Option<io::Error>,
    /// Answers the client made us owe it that it has not taken: those still queued, and
    /// for those in the write buffer the count of bytes written at which each will be out.
    owed_queued: usize,
    owed_written: VecDeque<u64>,
    /// How many bytes have been written to the client.
    written: u64,
    rst_tokens: f64,
    rst_at: Instant,
    /// The client sent GOAWAY: it opens no more streams.
    peer_going: bool,
    ending: Option<Ending>,
    finished: bool,
    /// How long the connection may be without an open stream, and how long a header block
    /// may take from its first byte to its last. `None`: for ever.
    idle: Option<Duration>,
    head: Option<Duration>,
    /// Running while there is no open stream.
    idle_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Running while a header block is under way.
    head_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<IO: Io> Connection<IO> {
    /// Sends our SETTINGS and reads the client's preface. The caller sets the time this
    /// may take.
    pub(crate) async fn handshake(io: IO, max_streams: u32, log: Option<Arc<dyn FrameLog>>) -> io::Result<Self> {
        let state = State {
            streams: HashMap::new(),
            sendable: VecDeque::new(),
            control: VecDeque::new(),
            conn_recv_window: i64::from(RECV_CONN_WINDOW),
            conn_unacked: 0,
            active: 0,
            lingering: VecDeque::new(),
            driver: None,
            over: false,
        };
        let mut conn = Connection {
            io,
            shared: Arc::new(Mutex::new(state)),
            log,
            events: Vec::new(),
            rbuf: BytesMut::with_capacity(READ_CHUNK),
            scratch: vec![0u8; READ_CHUNK].into_boxed_slice(),
            wbuf: BytesMut::new(),
            need_flush: false,
            decoder: frame::Decoder::new(frame::DEFAULT_MAX_FRAME_SIZE, MAX_HEADER_BLOCK),
            hpack_in: hpack::Decoder::new(HEADER_TABLE_SIZE),
            hpack_out: hpack::Encoder::new(),
            held: None,
            max_streams,
            last_stream: 0,
            peer_initial_window: DEFAULT_WINDOW,
            peer_max_frame: MAX_SEND_FRAME,
            conn_send_window: DEFAULT_WINDOW,
            client: Arc::default(),
            settings_seen: false,
            described: false,
            ready: VecDeque::new(),
            early: VecDeque::new(),
            early_error: None,
            owed_queued: 0,
            owed_written: VecDeque::new(),
            written: 0,
            rst_tokens: f64::from(RST_BURST),
            rst_at: Instant::now(),
            peer_going: false,
            ending: None,
            finished: false,
            idle: None,
            head: None,
            idle_timer: None,
            head_timer: None,
        };
        // The server's side of the preface waits for nothing.
        conn.put(Frame::Settings {
            ack: false,
            values: vec![
                (setting::MAX_CONCURRENT_STREAMS, max_streams),
                (setting::INITIAL_WINDOW_SIZE, RECV_STREAM_WINDOW),
                (setting::MAX_HEADER_LIST_SIZE, MAX_HEADER_LIST as u32),
            ],
        });
        conn.put(Frame::WindowUpdate { stream: 0, increment: RECV_CONN_WINDOW - DEFAULT_WINDOW as u32 });
        conn.report();
        conn.io.write_all(&conn.wbuf).await?;
        conn.io.flush().await?;
        conn.wbuf.clear();
        conn.need_flush = false;

        while conn.rbuf.len() < PREFACE.len() {
            if conn.io.read_buf(&mut conn.rbuf).await? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the client closed before its HTTP/2 preface"));
            }
            let have = conn.rbuf.len().min(PREFACE.len());
            if conn.rbuf[..have] != PREFACE[..have] {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "the client did not begin with the HTTP/2 preface"));
            }
        }
        conn.rbuf.advance(PREFACE.len());
        Ok(conn)
    }

    /// Bounds what a client may take of the proxy's time without asking for anything: `idle`
    /// is how long the connection may have no open stream (from the preface on, and again
    /// whenever its last stream has ended) before it is closed with GOAWAY and NO_ERROR;
    /// `head` how long a header block may take from its HEADERS frame's first byte to the
    /// frame that ends it, before the connection is ended as a protocol error. PING,
    /// SETTINGS and WINDOW_UPDATE do not make a connection less idle.
    pub(crate) fn timeouts(&mut self, idle: Duration, head: Duration) {
        (self.idle, self.head) = (Some(idle), Some(head));
    }

    /// Whether the client has begun a header block and not ended it: a HEADERS frame
    /// without END_HEADERS came, or the start of a HEADERS or CONTINUATION frame is all
    /// there is of it.
    fn head_under_way(&self) -> bool {
        self.decoder.in_block() || (!self.rbuf.is_empty() && matches!(self.rbuf.get(3), Some(&(frame::HEADERS | frame::CONTINUATION))))
    }

    /// Looks at the two clocks. Returns true when one has run out and the connection is now
    /// being ended.
    fn poll_timeouts(&mut self, cx: &mut Context<'_>) -> bool {
        let shared = self.shared.clone();
        let mut st = lock(&shared);
        // A block under way is not idleness: it has its own clock.
        let head_under_way = self.head_under_way();
        match self.head.filter(|_| head_under_way) {
            Some(head) => {
                let timer = self.head_timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(head)));
                if timer.as_mut().poll(cx).is_ready() {
                    self.head_timer = None;
                    self.fail(&mut st, Error::conn(code::PROTOCOL_ERROR, "a header block was begun and not finished in time"));
                    return true;
                }
            }
            None => self.head_timer = None,
        }
        match self.idle.filter(|_| st.active == 0 && self.ready.is_empty() && !head_under_way) {
            Some(idle) => {
                let timer = self.idle_timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
                if timer.as_mut().poll(cx).is_ready() {
                    self.idle_timer = None;
                    // Not an error: the client is told which streams were served (all it
                    // opened) and may come again.
                    self.put(Frame::GoAway { last_stream: self.last_stream, code: code::NO_ERROR, debug: Bytes::new() });
                    self.end(&mut st, None);
                    return true;
                }
            }
            None => self.idle_timer = None,
        }
        false
    }

    /// The next request; drives the whole connection while waiting. `None`: the client is
    /// gone, or the connection was ended (the error that ended it comes first, once).
    pub(crate) async fn accept(&mut self) -> Option<io::Result<Request>> {
        if let Some(request) = self.early.pop_front() {
            return Some(Ok(request));
        }
        if let Some(e) = self.early_error.take() {
            return Some(Err(e));
        }
        poll_fn(|cx| self.poll_drive(cx)).await
    }

    /// Waits for `work` and keeps the connection moving meanwhile, as `accept` does: frames
    /// are read and answered, bodies taken in, responses written. Requests that come in
    /// that time are kept and are what `accept` returns next, in their order; so is the
    /// error of a connection that ended in it. (How many can be kept is bounded as the
    /// streams are: by the cap on those open at once and the budget for those reset.)
    pub(crate) async fn while_driving<T>(&mut self, work: impl Future<Output = T>) -> T {
        tokio::pin!(work);
        poll_fn(|cx| {
            if let Poll::Ready(found) = work.as_mut().poll(cx) {
                return Poll::Ready(found);
            }
            loop {
                match self.poll_drive(cx) {
                    Poll::Ready(Some(Ok(request))) => self.early.push_back(request),
                    Poll::Ready(Some(Err(e))) => self.early_error = Some(e),
                    // Over, or nothing to do for now: `work` wakes this when it is done.
                    Poll::Ready(None) | Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await
    }

    fn event(&mut self, dir: Dir, stream: u32, kind: u8, flags: u8, length: u32, detail: Detail) -> Option<FrameEvent> {
        self.log.as_ref()?;
        Some(FrameEvent { at: time::OffsetDateTime::now_utc(), dir, stream, kind, flags, length, detail })
    }

    fn state_event(&mut self, dir: Dir, stream: u32, state: &'static str) {
        if let Some(ev) = self.event(dir, stream, 0, 0, 0, Detail::State(state)) {
            self.events.push(ev);
        }
    }

    /// Hands the events gathered to the log, in order.
    fn report(&mut self) {
        if let Some(log) = &self.log
            && !self.events.is_empty()
        {
            log.frames(&mut self.events);
        }
    }

    /// Writes a frame into the write buffer and reports it.
    fn put(&mut self, frame: Frame) {
        if let Some(ev) = self.event(Dir::Out, frame.stream(), frame.kind(), frame.flags(), frame.length() as u32, detail_of(&frame)) {
            self.events.push(ev);
        }
        frame.encode(&mut self.wbuf);
        self.need_flush = true;
        if let Frame::RstStream { stream, .. } = frame {
            self.state_event(Dir::Out, stream, "closed");
        }
    }

    /// Writes a header block: HEADERS, and CONTINUATIONs when it is longer than a frame.
    fn put_headers(&mut self, stream: u32, fields: Vec<Header>, end_stream: bool) {
        let mut block = BytesMut::new();
        self.hpack_out.encode(fields.iter().map(|h| (h.name.as_bytes(), &h.value[..])), &mut block);
        let mut block = block.freeze();
        let fragment = block.split_to(block.len().min(self.peer_max_frame));
        let first = Frame::Headers { stream, fragment, end_stream, end_headers: block.is_empty(), priority: None, padding: 0 };
        let detail = Detail::Headers { fields, priority: None, end_stream };
        if let Some(ev) = self.event(Dir::Out, stream, first.kind(), first.flags(), first.length() as u32, detail) {
            self.events.push(ev);
        }
        first.encode(&mut self.wbuf);
        self.need_flush = true;
        while !block.is_empty() {
            let fragment = block.split_to(block.len().min(self.peer_max_frame));
            self.put(Frame::Continuation { stream, fragment, end_headers: block.is_empty() });
        }
    }

    /// Queues an answer to something the client sent. They are counted: a client that
    /// makes us owe it answers and does not take them is not served for ever.
    fn owe(&mut self, st: &mut State, frame: Frame) -> Result<(), Error> {
        if self.owed_queued + self.owed_written.len() >= MAX_PENDING_CONTROL {
            return Err(Error::conn(code::ENHANCE_YOUR_CALM, "too many frames to answer, and the answers are not being read"));
        }
        self.owed_queued += 1;
        st.control.push_back((frame, true));
        Ok(())
    }

    /// One stream opened and reset, or refused: out of the budget for that.
    fn spend_reset(&mut self) -> Result<(), Error> {
        let now = Instant::now();
        let back = now.duration_since(self.rst_at).as_secs_f64() * f64::from(RST_PER_SECOND);
        self.rst_tokens = (self.rst_tokens + back).min(f64::from(RST_BURST));
        self.rst_at = now;
        if self.rst_tokens < 1.0 {
            return Err(Error::conn(code::ENHANCE_YOUR_CALM, "too many streams opened and reset"));
        }
        self.rst_tokens -= 1.0;
        Ok(())
    }

    /// Reports the HEADERS frame that was held back, and its CONTINUATIONs.
    fn release_held(&mut self, fields: Vec<Header>) {
        if let Some(mut held) = self.held.take() {
            if let Detail::Headers { fields: slot, .. } = &mut held.head.detail {
                *slot = fields;
            }
            self.events.push(held.head);
            self.events.append(&mut held.rest);
        }
    }

    /// Ends the connection for what the client did: GOAWAY, then close.
    fn fail(&mut self, st: &mut State, e: Error) {
        if self.ending.is_some() {
            return;
        }
        self.release_held(Vec::new());
        st.control.clear();
        self.owed_queued = 0;
        self.put(Frame::GoAway { last_stream: self.last_stream, code: e.code, debug: Bytes::from_static(e.why.as_bytes()) });
        let error = io::Error::new(io::ErrorKind::InvalidData, format!("HTTP/2 connection ended with {}: {}", code_name(e.code), e.why));
        self.end(st, Some(error));
    }

    fn end(&mut self, st: &mut State, error: Option<io::Error>) {
        Connection::<IO>::all_gone(st);
        self.ending = Some(Ending { error, deadline: Box::pin(tokio::time::sleep(GOODBYE_TIMEOUT)) });
    }

    /// Every stream ends with the connection.
    fn all_gone(st: &mut State) {
        st.over = true;
        st.control.clear();
        st.sendable.clear();
        let ids: Vec<u32> = st.streams.keys().copied().collect();
        for id in ids {
            st.close(id, Closed::Gone);
        }
    }

    /// What a frame's error means: for a stream, RST_STREAM; for the connection, its end.
    fn error(&mut self, st: &mut State, e: Error) {
        let Some(stream) = e.stream else { return self.fail(st, e) };
        st.close(stream, Closed::ByUs(e.code));
        if let Err(e) = self.owe(st, Frame::RstStream { stream, code: e.code }) {
            self.fail(st, e);
        }
    }

    /// Takes every whole frame out of the read buffer.
    fn process(&mut self) {
        let shared = self.shared.clone();
        let mut st = lock(&shared);
        while self.ending.is_none() {
            match self.decoder.decode(&mut self.rbuf) {
                Ok(None) => break,
                Ok(Some(decoded)) => {
                    if let Err(e) = self.on_frame(&mut st, decoded) {
                        self.error(&mut st, e);
                    }
                }
                Err(e) => self.error(&mut st, e),
            }
        }
    }

    fn on_frame(&mut self, st: &mut State, d: Decoded) -> Result<(), Error> {
        let Decoded { frame, kind, flags, length, block } = d;
        let event = self.event(Dir::In, frame.stream(), kind, flags, length, detail_of(&frame));
        match (&frame, event) {
            // Reported when the block is whole and its fields are known.
            (Frame::Headers { .. }, Some(head)) => self.held = Some(Held { head, rest: Vec::new() }),
            (Frame::Continuation { .. }, Some(ev)) => match &mut self.held {
                Some(held) => held.rest.push(ev),
                None => self.events.push(ev),
            },
            (_, Some(ev)) => self.events.push(ev),
            (_, None) => {}
        }
        if !self.settings_seen && !matches!(frame, Frame::Settings { ack: false, .. }) {
            self.release_held(Vec::new());
            return Err(Error::conn(code::PROTOCOL_ERROR, "the first frame was not SETTINGS"));
        }
        match frame {
            Frame::Settings { ack: true, .. } | Frame::Ping { ack: true, .. } | Frame::Unknown { .. } => Ok(()),
            Frame::Settings { ack: false, values } => self.on_settings(st, values),
            Frame::Ping { ack: false, opaque } => self.owe(st, Frame::Ping { ack: true, opaque }),
            Frame::GoAway { .. } => {
                self.peer_going = true;
                Ok(())
            }
            Frame::PushPromise { .. } => Err(Error::conn(code::PROTOCOL_ERROR, "PUSH_PROMISE from a client")),
            Frame::Priority { stream, priority } => {
                if !self.described && self.client.priorities.len() < MAX_PRIORITIES_KEPT {
                    Arc::make_mut(&mut self.client).priorities.push((stream, priority));
                }
                if priority.depends_on == stream {
                    return Err(Error::stream(stream, code::PROTOCOL_ERROR, "a stream that depends on itself"));
                }
                Ok(())
            }
            Frame::WindowUpdate { stream: 0, increment } => {
                if !self.described && self.client.window_update.is_none() {
                    Arc::make_mut(&mut self.client).window_update = Some(increment);
                }
                if increment == 0 {
                    return Err(Error::conn(code::PROTOCOL_ERROR, "WINDOW_UPDATE of nothing"));
                }
                self.conn_send_window += i64::from(increment);
                if self.conn_send_window > frame::MAX_WINDOW {
                    return Err(Error::conn(code::FLOW_CONTROL_ERROR, "the connection's window pushed past its largest size"));
                }
                st.requeue();
                Ok(())
            }
            Frame::WindowUpdate { stream, increment } => {
                if stream > self.last_stream {
                    return Err(Error::conn(code::PROTOCOL_ERROR, "WINDOW_UPDATE on a stream that was never opened"));
                }
                let Some(s) = st.streams.get_mut(&stream).filter(|s| s.closed.is_none()) else { return Ok(()) };
                if increment == 0 {
                    return Err(Error::stream(stream, code::PROTOCOL_ERROR, "WINDOW_UPDATE of nothing"));
                }
                s.send_window += i64::from(increment);
                if s.send_window > frame::MAX_WINDOW {
                    return Err(Error::stream(stream, code::FLOW_CONTROL_ERROR, "a stream's window pushed past its largest size"));
                }
                st.mark_sendable(stream);
                Ok(())
            }
            Frame::RstStream { stream, code } => {
                if stream > self.last_stream {
                    return Err(Error::conn(code::PROTOCOL_ERROR, "RST_STREAM on a stream that was never opened"));
                }
                if st.close(stream, Closed::ByPeer(code)) {
                    self.state_event(Dir::In, stream, "closed");
                    self.spend_reset()?;
                }
                Ok(())
            }
            Frame::Data { stream, data, end_stream, .. } => self.on_data(st, stream, data, end_stream, length as usize),
            Frame::Headers { .. } | Frame::Continuation { .. } => match block {
                Some(block) => self.on_block(st, block),
                None => Ok(()),
            },
        }
    }

    fn on_settings(&mut self, st: &mut State, values: Vec<(u16, u32)>) -> Result<(), Error> {
        // Each value is judged; of a setting named several times the last one counts, and is
        // applied once: a frame full of window sizes is not a walk over the streams for each.
        let mut initial_window = None;
        for (id, value) in &values {
            match *id {
                setting::ENABLE_PUSH if *value > 1 => return Err(Error::conn(code::PROTOCOL_ERROR, "ENABLE_PUSH that is neither 0 nor 1")),
                setting::MAX_FRAME_SIZE => {
                    if !(frame::DEFAULT_MAX_FRAME_SIZE..=0xff_ffff).contains(value) {
                        return Err(Error::conn(code::PROTOCOL_ERROR, "MAX_FRAME_SIZE outside what it may be"));
                    }
                    self.peer_max_frame = (*value as usize).min(MAX_SEND_FRAME);
                }
                setting::INITIAL_WINDOW_SIZE => {
                    if i64::from(*value) > frame::MAX_WINDOW {
                        return Err(Error::conn(code::FLOW_CONTROL_ERROR, "INITIAL_WINDOW_SIZE above the largest window"));
                    }
                    initial_window = Some(i64::from(*value));
                }
                _ => {}
            }
        }
        if let Some(initial_window) = initial_window {
            // Every stream's window moves by the difference; it may go below zero.
            let delta = initial_window - self.peer_initial_window;
            self.peer_initial_window = initial_window;
            for s in st.streams.values_mut().filter(|s| s.closed.is_none()) {
                s.send_window += delta;
                if s.send_window > frame::MAX_WINDOW {
                    return Err(Error::conn(code::FLOW_CONTROL_ERROR, "INITIAL_WINDOW_SIZE pushed a stream's window past its largest size"));
                }
            }
            st.requeue();
        }
        if !self.settings_seen {
            self.settings_seen = true;
            Arc::make_mut(&mut self.client).settings = values;
        }
        self.owe(st, Frame::Settings { ack: true, values: Vec::new() })
    }

    /// `cost` is what the frame counts in flow control: its payload with the padding.
    fn on_data(&mut self, st: &mut State, id: u32, data: Bytes, end_stream: bool, cost: usize) -> Result<(), Error> {
        if id > self.last_stream {
            return Err(Error::conn(code::PROTOCOL_ERROR, "DATA on a stream that was never opened"));
        }
        st.conn_recv_window -= cost as i64;
        if st.conn_recv_window < 0 {
            return Err(Error::conn(code::FLOW_CONTROL_ERROR, "more DATA than the connection's window allowed"));
        }
        let Some(s) = st.streams.get_mut(&id).filter(|s| s.closed.is_none()) else {
            // Nobody will take it: its window goes straight back.
            st.release_conn(cost);
            if st.lingering.contains(&id) {
                return Ok(());
            }
            return Err(Error::stream(id, code::STREAM_CLOSED, "DATA on a stream that has ended"));
        };
        if s.remote_done {
            st.release_conn(cost);
            return Err(Error::stream(id, code::STREAM_CLOSED, "DATA after the end of the stream"));
        }
        s.recv_window -= cost as i64;
        if s.recv_window < 0 {
            st.release_conn(cost);
            return Err(Error::stream(id, code::FLOW_CONTROL_ERROR, "more DATA than the stream's window allowed"));
        }
        // Padding is nobody's to take, and neither is a body nobody reads.
        let kept = if s.body_alive { data.len() } else { 0 };
        if kept > 0 {
            s.recv_buffered += kept;
            s.recv.push_back(data);
        }
        // A body nobody takes for now is not counted against the connection.
        let parked = if s.parked { kept } else { 0 };
        s.conn_given += parked;
        let local_done = s.local_done;
        if end_stream {
            s.remote_done = true;
        }
        if let Some(waker) = s.recv_waker.take() {
            waker.wake();
        }
        st.release_stream(id, cost - kept);
        st.release_conn(cost - kept + parked);
        if end_stream {
            self.remote_ended(st, id, local_done);
        }
        Ok(())
    }

    /// The client's END_STREAM on a stream that is open.
    fn remote_ended(&mut self, st: &mut State, id: u32, local_done: bool) {
        if local_done {
            st.close(id, Closed::Done);
            self.state_event(Dir::In, id, "closed");
        } else {
            self.state_event(Dir::In, id, "half_closed_remote");
        }
    }

    fn on_block(&mut self, st: &mut State, block: frame::Block) -> Result<(), Error> {
        // Decoded whatever becomes of the stream: the table is the connection's.
        let fields = match self.hpack_in.decode(&block.bytes, MAX_HEADER_LIST) {
            Ok(fields) => fields,
            Err(e) => {
                self.release_held(Vec::new());
                return Err(match e {
                    hpack::Error::Compression(why) => Error::conn(code::COMPRESSION_ERROR, why),
                    hpack::Error::TooLarge => Error::conn(code::ENHANCE_YOUR_CALM, "a header block that decodes to more than is taken"),
                });
            }
        };
        let headers: Vec<Header> =
            fields.iter().map(|(name, value)| Header { name: String::from_utf8_lossy(name).into_owned(), value: value.to_vec() }).collect();
        self.release_held(if self.log.is_some() { headers.clone() } else { Vec::new() });

        let id = block.stream;
        if id % 2 == 0 {
            return Err(Error::conn(code::PROTOCOL_ERROR, "a client's stream with an even id"));
        }
        if id > self.last_stream {
            if self.peer_going {
                return Ok(());
            }
            self.last_stream = id;
            // A stream that is not let begin is answered with RST_STREAM. The client may have
            // sent its body and trailers before it reads that: they are let pass, as for a
            // stream that was reset later.
            let not_begun = |st: &mut State, code: u32, why: &'static str| {
                if !block.end_stream {
                    st.linger(id);
                }
                Error::stream(id, code, why)
            };
            if block.priority.is_some_and(|p| p.depends_on == id) {
                return Err(not_begun(st, code::PROTOCOL_ERROR, "a stream that depends on itself"));
            }
            if st.active >= self.max_streams {
                self.spend_reset()?;
                return Err(not_begun(st, code::REFUSED_STREAM, "more streams than MAX_CONCURRENT_STREAMS"));
            }
            if let Err(why) = check_request(&fields) {
                return Err(not_begun(st, code::PROTOCOL_ERROR, why));
            }
            if !self.described {
                self.described = true;
                let client = Arc::make_mut(&mut self.client);
                client.headers_priority = block.priority;
                client.pseudo_order = headers.iter().filter(|h| h.name.starts_with(':')).map(|h| h.name.clone()).collect();
            }
            let stream = Stream {
                recv: VecDeque::new(),
                recv_buffered: 0,
                parked: false,
                conn_given: 0,
                recv_window: i64::from(RECV_STREAM_WINDOW),
                recv_unacked: 0,
                trailers: None,
                remote_done: block.end_stream,
                recv_lost: false,
                recv_waker: None,
                body_alive: true,
                send_window: self.peer_initial_window,
                send_q: VecDeque::new(),
                in_sendable: false,
                end_queued: false,
                local_done: false,
                send_lost: false,
                send_waker: None,
                respond_alive: true,
                closed: None,
            };
            st.streams.insert(id, stream);
            st.active += 1;
            self.state_event(Dir::In, id, if block.end_stream { "half_closed_remote" } else { "open" });
            self.ready.push_back(Request {
                stream: id,
                headers,
                client: self.client.clone(),
                body: RecvBody { shared: self.shared.clone(), id },
                respond: Respond { shared: self.shared.clone(), id },
            });
            return Ok(());
        }

        // A stream that exists, or did: these can only be trailers.
        let Some(s) = st.streams.get_mut(&id).filter(|s| s.closed.is_none()) else {
            if st.lingering.contains(&id) {
                return Ok(());
            }
            return Err(Error::conn(code::PROTOCOL_ERROR, "HEADERS on a stream id that is not new"));
        };
        if s.remote_done {
            return Err(Error::stream(id, code::STREAM_CLOSED, "HEADERS after the end of the stream"));
        }
        if !block.end_stream {
            return Err(Error::stream(id, code::PROTOCOL_ERROR, "trailers that do not end the stream"));
        }
        if fields.iter().any(|(name, value)| name.starts_with(b":") || !field_ok(name, value)) {
            return Err(Error::stream(id, code::PROTOCOL_ERROR, "trailers with a pseudo-header or a field that is none"));
        }
        s.trailers = Some(headers);
        s.remote_done = true;
        let local_done = s.local_done;
        if let Some(waker) = s.recv_waker.take() {
            waker.wake();
        }
        self.remote_ended(st, id, local_done);
        Ok(())
    }

    /// Moves what is queued into the write buffer: our own frames first, then the streams'
    /// in turn, each as far as the client's windows allow.
    fn fill(&mut self) {
        let shared = self.shared.clone();
        let mut st = lock(&shared);
        if self.ending.is_some() {
            return;
        }
        loop {
            while let Some((frame, owed)) = st.control.pop_front() {
                self.put(frame);
                if owed {
                    self.owed_queued -= 1;
                    self.owed_written.push_back(self.written + self.wbuf.len() as u64);
                }
            }
            while self.wbuf.len() < WRITE_HIGH_WATER {
                let Some(id) = st.sendable.pop_front() else { break };
                let Some(s) = st.streams.get_mut(&id) else { continue };
                s.in_sendable = false;
                if s.closed.is_some() {
                    continue;
                }
                let ended = match s.send_q.front_mut() {
                    None => continue,
                    Some(SendItem::Head { fields, end_stream }) => {
                        let (fields, end_stream) = (std::mem::take(fields), *end_stream);
                        s.send_q.pop_front();
                        self.put_headers(id, fields, end_stream);
                        end_stream
                    }
                    Some(SendItem::Data { data, end_stream }) => {
                        let window = s.send_window.min(self.conn_send_window).clamp(0, self.peer_max_frame as i64) as usize;
                        let n = data.len().min(window);
                        if n == 0 && !data.is_empty() {
                            // Out of window: back in line when the client gives some.
                            continue;
                        }
                        let piece = data.split_to(n);
                        let end_stream = data.is_empty() && *end_stream;
                        if data.is_empty() {
                            s.send_q.pop_front();
                        }
                        s.send_window -= n as i64;
                        self.conn_send_window -= n as i64;
                        self.put(Frame::Data { stream: id, data: piece, end_stream, padding: 0 });
                        end_stream
                    }
                };
                if s.send_q.is_empty() {
                    if let Some(waker) = s.send_waker.take() {
                        waker.wake();
                    }
                }
                if ended {
                    s.local_done = true;
                    if s.remote_done {
                        st.close(id, Closed::Done);
                        self.state_event(Dir::Out, id, "closed");
                    } else if !s.body_alive {
                        // Nobody wants the rest of the request: the client need not send it.
                        st.reset(id, code::NO_ERROR);
                    } else {
                        self.state_event(Dir::Out, id, "half_closed_local");
                    }
                } else {
                    st.mark_sendable(id);
                }
            }
            if st.control.is_empty() {
                break;
            }
        }
    }

    /// The connection is over without a word: the client is gone, or the transport failed.
    fn over(&mut self, error: Option<io::Error>) -> Poll<Option<io::Result<Request>>> {
        Connection::<IO>::all_gone(&mut lock(&self.shared));
        self.finished = true;
        self.ready.clear();
        Poll::Ready(error.map(Err))
    }

    fn poll_drive(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Request>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        {
            let mut st = lock(&self.shared);
            if !st.driver.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                st.driver = Some(cx.waker().clone());
            }
        }
        for _ in 0..ROUNDS_PER_POLL {
            if self.ending.is_none() && !self.rbuf.is_empty() {
                self.process();
                self.report();
            }
            if let Some(request) = self.ready.pop_front() {
                return Poll::Ready(Some(Ok(request)));
            }

            // Write what there is, as far as the client takes it.
            loop {
                if self.wbuf.len() < WRITE_HIGH_WATER {
                    self.fill();
                    self.report();
                }
                if self.wbuf.is_empty() {
                    break;
                }
                match Pin::new(&mut self.io).poll_write(cx, &self.wbuf) {
                    Poll::Ready(Ok(0)) => return self.over(Some(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(n)) => {
                        self.wbuf.advance(n);
                        self.written += n as u64;
                        while self.owed_written.front().is_some_and(|end| *end <= self.written) {
                            self.owed_written.pop_front();
                        }
                    }
                    Poll::Ready(Err(e)) => return self.over(Some(e)),
                    Poll::Pending => break,
                }
            }
            if self.wbuf.is_empty() {
                if self.need_flush {
                    match Pin::new(&mut self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(e)) => return self.over(Some(e)),
                        Poll::Pending => {}
                    }
                }
            }

            // The client's GOAWAY: when its streams are done, so is the connection.
            if self.ending.is_none() && self.peer_going && self.wbuf.is_empty() {
                let shared = self.shared.clone();
                let mut st = lock(&shared);
                if st.active == 0 {
                    self.end(&mut st, None);
                }
            }
            if let Some(ending) = &mut self.ending {
                let late = ending.deadline.as_mut().poll(cx).is_ready();
                let written = self.wbuf.is_empty() && !self.need_flush;
                if !late && (!written || Pin::new(&mut self.io).poll_shutdown(cx).is_pending()) {
                    return Poll::Pending;
                }
                let error = ending.error.take();
                return self.over(error);
            }

            if self.poll_timeouts(cx) {
                // The goodbye is in the write buffer: the next round writes it and closes.
                self.report();
                continue;
            }
            let mut buf = ReadBuf::new(&mut self.scratch);
            match Pin::new(&mut self.io).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if buf.filled().is_empty() => return self.over(None),
                Poll::Ready(Ok(())) => self.rbuf.extend_from_slice(buf.filled()),
                Poll::Ready(Err(e)) => return self.over(Some(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        // A client that never lets the reads run dry does not keep the task to itself.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<IO> Drop for Connection<IO> {
    fn drop(&mut self) {
        let mut st = lock(&self.shared);
        st.over = true;
        st.control.clear();
        st.sendable.clear();
        let ids: Vec<u32> = st.streams.keys().copied().collect();
        for id in ids {
            st.close(id, Closed::Gone);
        }
    }
}

#[cfg(test)]
#[path = "conn_tests.rs"]
mod tests;
