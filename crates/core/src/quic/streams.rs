//! HTTP/3 streams for the shared request path.
//!
//! - [`Conn`] puts `h3` on a `quinn` connection. It does what the `h3-quinn` crate does —
//!   a stream of `quinn` is a stream of `h3` — and one thing more: for every request stream
//!   it keeps what tells when the client stops reading the response ([`Stopped`]), which
//!   `h3` does not show. A client that gives up a request (Chrome's stop button, a page
//!   that went away) sends STOP_SENDING, often with nothing else: without it an exchange
//!   that waits for its site, or at a breakpoint, would never learn that nobody waits for
//!   it any more.
//! - [`H3Body`] and [`H3Out`] are a request stream's two halves as
//!   [`crate::listener::serve_stream`] takes them, as `h2srv`'s are for HTTP/2.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use futures_util::{Stream, StreamExt};
use h3::error::Code;
use h3::quic::{ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use tokio::sync::{Notify, watch};

use crate::http1::Header;
use crate::listener::{Reset, StreamBody, StreamOut};

type Accepting<T> = Pin<Box<dyn Stream<Item = Result<T, quinn::ConnectionError>> + Send + Sync>>;

/// What tells when the client stopped reading a response: `Some(code)` from its
/// STOP_SENDING, `None` once the stream ended otherwise.
pub(crate) type StoppedFuture = Pin<Box<dyn Future<Output = Option<u64>> + Send + Sync>>;

/// The STOP_SENDING watch of each request stream a connection accepted, by stream id,
/// until the request's handler takes it. At most a few hundred: a stream that never became
/// a request is let go of with the oldest.
#[derive(Clone, Default)]
pub(crate) struct Stopped(Arc<Mutex<VecDeque<(u64, StoppedFuture)>>>);

/// How many watches are kept for streams whose handler has not taken them.
const STOPPED_KEPT: usize = 512;

impl Stopped {
    fn register(&self, send: &quinn::SendStream) {
        let stopped = send.stopped();
        let id = u64::from(send.id());
        let mut kept = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if kept.len() >= STOPPED_KEPT {
            kept.pop_front();
        }
        kept.push_back((id, Box::pin(async move { stopped.await.ok().flatten().map(quinn::VarInt::into_inner) })));
    }

    /// The watch of stream `id`, once.
    pub(crate) fn take(&self, id: u64) -> Option<StoppedFuture> {
        let mut kept = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let at = kept.iter().position(|(stream, _)| *stream == id)?;
        kept.remove(at).map(|(_, stopped)| stopped)
    }
}

fn connection_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose { error_code: close.error_code.into_inner() },
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

fn stream_error_of_connection(e: quinn::ConnectionError) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming { connection_error: connection_error(e) }
}

fn stream_id(id: quinn::StreamId) -> StreamId {
    StreamId::try_from(u64::from(id)).expect("a QUIC stream id is a valid HTTP/3 stream id")
}

/// `h3`'s connection on a `quinn` one.
pub(crate) struct Conn {
    conn: quinn::Connection,
    stopped: Stopped,
    incoming_bi: Accepting<(quinn::SendStream, quinn::RecvStream)>,
    incoming_uni: Accepting<quinn::RecvStream>,
    opener: Opener,
}

impl Conn {
    pub(crate) fn new(conn: quinn::Connection, stopped: Stopped) -> Conn {
        let bi = conn.clone();
        let uni = conn.clone();
        Conn {
            conn: conn.clone(),
            stopped,
            incoming_bi: Box::pin(futures_util::stream::unfold(bi, |conn| async { Some((conn.accept_bi().await, conn)) })),
            incoming_uni: Box::pin(futures_util::stream::unfold(uni, |conn| async { Some((conn.accept_uni().await, conn)) })),
            opener: Opener::new(conn),
        }
    }
}

impl<B: Buf> h3::quic::Connection<B> for Conn {
    type RecvStream = RecvHalf;
    type OpenStreams = Opener;

    fn poll_accept_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx)).expect("never ends").map_err(connection_error)?;
        Poll::Ready(Ok(RecvHalf { stream: recv }))
    }

    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let (send, recv) = ready!(self.incoming_bi.poll_next_unpin(cx)).expect("never ends").map_err(connection_error)?;
        self.stopped.register(&send);
        Poll::Ready(Ok(Bidi { send: SendHalf::new(send), recv: RecvHalf { stream: recv } }))
    }

    fn opener(&self) -> Self::OpenStreams {
        Opener::new(self.conn.clone())
    }
}

impl<B: Buf> h3::quic::OpenStreams<B> for Conn {
    type BidiStream = Bidi<B>;
    type SendStream = SendHalf<B>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        h3::quic::OpenStreams::<B>::poll_open_bidi(&mut self.opener, cx)
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        h3::quic::OpenStreams::<B>::poll_open_send(&mut self.opener, cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX), reason);
    }
}

/// Opens the streams `h3` sends on (its control and QPACK streams).
pub(crate) struct Opener {
    conn: quinn::Connection,
    opening_bi: Option<Accepting<(quinn::SendStream, quinn::RecvStream)>>,
    opening_uni: Option<Accepting<quinn::SendStream>>,
}

impl Opener {
    fn new(conn: quinn::Connection) -> Opener {
        Opener { conn, opening_bi: None, opening_uni: None }
    }
}

impl<B: Buf> h3::quic::OpenStreams<B> for Opener {
    type BidiStream = Bidi<B>;
    type SendStream = SendHalf<B>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let conn = self.conn.clone();
        let opening = self.opening_bi.get_or_insert_with(|| Box::pin(futures_util::stream::unfold(conn, |conn| async { Some((conn.open_bi().await, conn)) })));
        let (send, recv) = ready!(opening.poll_next_unpin(cx)).expect("never ends").map_err(stream_error_of_connection)?;
        Poll::Ready(Ok(Bidi { send: SendHalf::new(send), recv: RecvHalf { stream: recv } }))
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let conn = self.conn.clone();
        let opening = self.opening_uni.get_or_insert_with(|| Box::pin(futures_util::stream::unfold(conn, |conn| async { Some((conn.open_uni().await, conn)) })));
        let send = ready!(opening.poll_next_unpin(cx)).expect("never ends").map_err(stream_error_of_connection)?;
        Poll::Ready(Ok(SendHalf::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX), reason);
    }
}

/// A bidirectional stream: a request's.
pub(crate) struct Bidi<B: Buf> {
    send: SendHalf<B>,
    recv: RecvHalf,
}

impl<B: Buf> h3::quic::BidiStream<B> for Bidi<B> {
    type SendStream = SendHalf<B>;
    type RecvStream = RecvHalf;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> h3::quic::RecvStream for Bidi<B> {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> h3::quic::SendStream<B> for Bidi<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

/// A stream's receiving half.
pub(crate) struct RecvHalf {
    stream: quinn::RecvStream,
}

impl h3::quic::RecvStream for RecvHalf {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        // `read_chunk` keeps nothing in its future: made anew for every poll, it loses nothing.
        let read = self.stream.read_chunk(usize::MAX, true);
        futures_util::pin_mut!(read);
        Poll::Ready(match ready!(read.poll(cx)) {
            Ok(chunk) => Ok(chunk.map(|chunk| chunk.bytes)),
            Err(quinn::ReadError::Reset(code)) => Err(StreamErrorIncoming::StreamTerminated { error_code: code.into_inner() }),
            Err(quinn::ReadError::ConnectionLost(e)) => Err(stream_error_of_connection(e)),
            Err(other) => Err(StreamErrorIncoming::Unknown(Box::new(other))),
        })
    }

    fn stop_sending(&mut self, error_code: u64) {
        let _ = self.stream.stop(quinn::VarInt::from_u64(error_code).unwrap_or(quinn::VarInt::MAX));
    }

    fn recv_id(&self) -> StreamId {
        stream_id(self.stream.id())
    }
}

/// A stream's sending half.
pub(crate) struct SendHalf<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> SendHalf<B> {
    fn new(stream: quinn::SendStream) -> SendHalf<B> {
        SendHalf { stream, writing: None }
    }
}

impl<B: Buf> h3::quic::SendStream<B> for SendHalf<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = &mut self.writing {
            while data.has_remaining() {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk())).map_err(|e| match e {
                    quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated { error_code: code.into_inner() },
                    quinn::WriteError::ConnectionLost(e) => stream_error_of_connection(e),
                    other => StreamErrorIncoming::Unknown(Box::new(other)),
                })?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError("data was given while the stream was not ready".into()),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(self.stream.finish().map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))))
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self.stream.reset(quinn::VarInt::from_u64(reset_code).unwrap_or(quinn::VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        stream_id(self.stream.id())
    }
}

// ---------------------------------------------------------------------------------------
// A request stream's halves for the shared path.

pub(crate) type RequestStream<S> = h3::server::RequestStream<S, Bytes>;

/// The fields of a header map as the record keeps them: in the map's order, a name as often
/// as it has values.
pub(crate) fn fields_of(map: &http::HeaderMap) -> Vec<Header> {
    map.iter().map(|(name, value)| Header::new(name.as_str(), value.as_bytes())).collect()
}

/// A header map of `fields`; a field that is not one (a name with capitals, a value with a
/// line break) is left out.
fn map_of(fields: &[Header]) -> http::HeaderMap {
    let mut map = http::HeaderMap::with_capacity(fields.len());
    for field in fields {
        if let (Ok(name), Ok(value)) = (http::HeaderName::from_bytes(field.name.as_bytes()), http::HeaderValue::from_bytes(&field.value)) {
            map.append(name, value);
        }
    }
    map
}

enum BodyState {
    Data,
    /// The body is over; trailers may follow.
    Trailers,
    Ended,
    Failed,
}

/// The request body of an HTTP/3 stream.
pub(crate) struct H3Body {
    recv: RequestStream<RecvHalf>,
    state: BodyState,
    /// A piece read before the shared path asked (to learn whether there is a body at all).
    first: Option<Bytes>,
    trailers: Vec<Header>,
}

impl H3Body {
    pub(crate) fn new(recv: RequestStream<RecvHalf>) -> H3Body {
        H3Body { recv, state: BodyState::Data, first: None, trailers: Vec::new() }
    }

    /// Reads ahead to the body's first piece or its end, whichever is there first: a GET
    /// whose stream ended with its head goes on as one without a body, as the client sent
    /// it, not as one with an empty body of unknown length.
    pub(crate) async fn settle(&mut self) {
        if let Some(Ok(piece)) = self.next().await {
            self.first = Some(piece);
        }
    }

    async fn next(&mut self) -> Option<io::Result<Bytes>> {
        loop {
            match self.state {
                BodyState::Data => match self.recv.recv_data().await {
                    Ok(Some(mut piece)) => {
                        let piece = piece.copy_to_bytes(piece.remaining());
                        if !piece.is_empty() {
                            return Some(Ok(piece));
                        }
                    }
                    Ok(None) => self.state = BodyState::Trailers,
                    Err(e) => {
                        self.state = BodyState::Failed;
                        return Some(Err(io::Error::other(e.to_string())));
                    }
                },
                BodyState::Trailers => match self.recv.recv_trailers().await {
                    Ok(trailers) => {
                        self.trailers = trailers.as_ref().map(fields_of).unwrap_or_default();
                        self.state = BodyState::Ended;
                        return None;
                    }
                    Err(e) => {
                        self.state = BodyState::Failed;
                        return Some(Err(io::Error::other(e.to_string())));
                    }
                },
                BodyState::Ended => return None,
                BodyState::Failed => return Some(Err(io::Error::other("the request stream broke off"))),
            }
        }
    }
}

impl StreamBody for H3Body {
    fn data(&mut self) -> impl Future<Output = Option<io::Result<Bytes>>> + Send + '_ {
        async move {
            if let Some(first) = self.first.take() {
                return Some(Ok(first));
            }
            self.next().await
        }
    }

    fn trailers(&mut self) -> Vec<Header> {
        std::mem::take(&mut self.trailers)
    }

    fn is_received(&self) -> bool {
        self.is_end_stream()
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && matches!(self.state, BodyState::Ended)
    }

    /// QUIC has a window per stream: one that waits holds no other back beyond its own
    /// window's share of the connection's ([`super::CONNECTION_WINDOW`]).
    fn park(&mut self, _parked: bool) {}
}

/// One thing to write on a response stream.
enum Item {
    Head(u16, Vec<Header>),
    Data(Bytes),
    Trailers(Vec<Header>),
    Finish,
}

#[derive(Default)]
struct OutState {
    queue: VecDeque<Item>,
    /// An item is being written.
    writing: bool,
    /// The response's end is queued.
    end_queued: bool,
    /// Why the stream ended otherwise than by its response: nothing more can go out.
    failed: Option<String>,
    /// Asked for: the stream is to be reset with this code.
    reset: Option<Code>,
    /// The exchange let go of the stream.
    dropped: bool,
}

/// The response side of an HTTP/3 stream. A task of its own writes what is queued (`h3`
/// writes only while it is awaited, and a write given up halfway cannot be gone on with),
/// and watches meanwhile for the client stopping the stream or its connection ending.
pub(crate) struct H3Out {
    state: Arc<Mutex<OutState>>,
    wake: Arc<Notify>,
    progress: watch::Receiver<u64>,
}

impl H3Out {
    /// The writer of `send`, started among `tasks`. `stopped` is the stream's STOP_SENDING
    /// watch, when the connection had one for it.
    pub(crate) fn start(send: RequestStream<SendHalf<Bytes>>, stopped: Option<StoppedFuture>, conn: quinn::Connection, tasks: &crate::listener::Tasks) -> H3Out {
        let state = Arc::new(Mutex::new(OutState::default()));
        let wake = Arc::new(Notify::new());
        let (bump, progress) = watch::channel(0u64);
        tasks.spawn(write(send, stopped, conn, state.clone(), wake.clone(), bump));
        H3Out { state, wake, progress }
    }

    fn queue(&mut self, items: impl IntoIterator<Item = Item>, ends: bool) -> io::Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(why) = &st.failed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, why.clone()));
        }
        if st.end_queued {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the response has already ended"));
        }
        st.queue.extend(items);
        st.end_queued = ends;
        drop(st);
        self.wake.notify_one();
        Ok(())
    }
}

impl Drop for H3Out {
    fn drop(&mut self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).dropped = true;
        self.wake.notify_one();
    }
}

impl StreamOut for H3Out {
    fn send_head(&mut self, status: u16, headers: Vec<Header>, end_stream: bool) -> io::Result<()> {
        let mut items = vec![Item::Head(status, headers)];
        if end_stream {
            items.push(Item::Finish);
        }
        self.queue(items, end_stream)
    }

    fn send_data(&mut self, data: Bytes, end_stream: bool) -> io::Result<()> {
        let mut items = Vec::new();
        if !data.is_empty() {
            items.push(Item::Data(data));
        }
        if end_stream {
            items.push(Item::Finish);
        }
        self.queue(items, end_stream)
    }

    fn send_trailers(&mut self, trailers: Vec<Header>) -> io::Result<()> {
        self.queue([Item::Trailers(trailers)], true)
    }

    fn send_informational(&mut self, status: u16, headers: Vec<Header>) -> io::Result<()> {
        if !(100..200).contains(&status) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{status} is not an informational status")));
        }
        self.queue([Item::Head(status, headers)], false)
    }

    fn sent(&self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        let mut progress = self.progress.clone();
        async move {
            loop {
                progress.borrow_and_update();
                {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(why) = &st.failed {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, why.clone()));
                    }
                    if st.queue.is_empty() && !st.writing {
                        return Ok(());
                    }
                }
                if progress.changed().await.is_err() {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the stream's writer has ended"));
                }
            }
        }
    }

    fn cancelled(&self) -> impl Future<Output = io::Error> + Send + '_ {
        let mut progress = self.progress.clone();
        async move {
            loop {
                progress.borrow_and_update();
                if let Some(why) = &self.state.lock().unwrap_or_else(|e| e.into_inner()).failed {
                    return io::Error::new(io::ErrorKind::ConnectionReset, why.clone());
                }
                // The writer is done: the response ended as it should, and nothing will
                // cancel it now.
                if progress.changed().await.is_err() {
                    return std::future::pending().await;
                }
            }
        }
    }

    fn reset(&mut self, why: Reset) {
        let code = match why {
            Reset::Cancel => Code::H3_REQUEST_CANCELLED,
            Reset::Internal => Code::H3_INTERNAL_ERROR,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.reset = Some(code);
        st.failed.get_or_insert_with(|| "the stream was reset by the proxy".to_string());
        drop(st);
        self.wake.notify_one();
    }
}

/// What the writer does next.
enum Next {
    Write(Item),
    Wait,
    Reset(Code),
    /// Nothing is left to write and nothing more will be queued.
    Done,
}

/// The writer of one response stream: writes what is queued, in order; ends the stream when
/// the response is over, resets it when asked or when the exchange let go of it unfinished.
async fn write(mut send: RequestStream<SendHalf<Bytes>>, stopped: Option<StoppedFuture>, conn: quinn::Connection, state: Arc<Mutex<OutState>>, wake: Arc<Notify>, bump: watch::Sender<u64>) {
    let mut stopped = stopped.unwrap_or_else(|| Box::pin(std::future::pending()));
    let fail = |why: String| {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.writing = false;
        st.failed.get_or_insert(why);
        drop(st);
        bump.send_modify(|n| *n += 1);
    };
    loop {
        let next = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(code) = st.reset.take() {
                Next::Reset(code)
            } else if let Some(item) = st.queue.pop_front() {
                st.writing = true;
                Next::Write(item)
            } else if st.dropped {
                if st.end_queued || st.failed.is_some() { Next::Done } else { Next::Reset(Code::H3_REQUEST_CANCELLED) }
            } else if st.failed.is_some() {
                Next::Done
            } else {
                Next::Wait
            }
        };
        match next {
            Next::Done => return,
            Next::Reset(code) => {
                send.stop_stream(code);
                return;
            }
            Next::Wait => {
                tokio::select! {
                    () = wake.notified() => {}
                    code = &mut stopped => {
                        if let Some(code) = code {
                            fail(format!("the client stopped reading the response (STOP_SENDING, {})", Code::from(code)));
                        }
                        stopped = Box::pin(std::future::pending());
                    }
                    e = conn.closed() => return fail(format!("the connection ended: {e}")),
                }
            }
            Next::Write(item) => {
                let written = async {
                    match item {
                        Item::Head(status, headers) => {
                            let mut response = http::Response::new(());
                            *response.status_mut() = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::BAD_GATEWAY);
                            *response.headers_mut() = map_of(&headers);
                            send.send_response(response).await
                        }
                        Item::Data(data) => send.send_data(data).await,
                        Item::Trailers(trailers) => match send.send_trailers(map_of(&trailers)).await {
                            Ok(()) => send.finish().await,
                            Err(e) => Err(e),
                        },
                        Item::Finish => send.finish().await,
                    }
                };
                let result = tokio::select! {
                    written = written => written.map_err(|e| e.to_string()),
                    code = &mut stopped => Err(match code {
                        Some(code) => format!("the client stopped reading the response (STOP_SENDING, {})", Code::from(code)),
                        None => "the stream ended".to_string(),
                    }),
                    e = conn.closed() => Err(format!("the connection ended: {e}")),
                };
                match result {
                    Ok(()) => {
                        state.lock().unwrap_or_else(|e| e.into_inner()).writing = false;
                        bump.send_modify(|n| *n += 1);
                    }
                    // A write the client's STOP_SENDING refused ("Remote reset") says so by
                    // that: the STOP_SENDING is there by then.
                    Err(why) => {
                        let why = match futures_util::FutureExt::now_or_never(&mut stopped) {
                            Some(Some(code)) => format!("the client stopped reading the response (STOP_SENDING, {})", Code::from(code)),
                            _ => why,
                        };
                        return fail(why);
                    }
                }
            }
        }
    }
}
