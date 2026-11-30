//! The connection against a client that writes its own frames, over an in-memory pipe.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;

use super::super::frame::{self, CONTINUATION, DATA, Frame, HEADERS, PING, SETTINGS, code, flag, setting};
use super::super::{ClientH2, Detail, Dir, FrameEvent, FrameLog, Priority, hpack};
use super::*;
use crate::http1::Header;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const PIPE: usize = 64 * 1024;

#[derive(Default)]
struct Log(Mutex<Vec<FrameEvent>>);

impl FrameLog for Log {
    fn frame(&self, ev: FrameEvent) {
        self.0.lock().unwrap().push(ev);
    }
}

impl Log {
    /// The frames of one direction as `(type, stream)`, state changes left out.
    fn frames(&self, dir: Dir) -> Vec<(u8, u32)> {
        let events = self.0.lock().unwrap();
        events.iter().filter(|e| e.dir == dir && !matches!(e.detail, Detail::State(_))).map(|e| (e.kind, e.stream)).collect()
    }

    fn states(&self, stream: u32) -> Vec<&'static str> {
        let events = self.0.lock().unwrap();
        events.iter().filter(|e| e.stream == stream).filter_map(|e| if let Detail::State(s) = e.detail { Some(s) } else { None }).collect()
    }
}

/// The server's side of a test: the requests as `accept` yields them, and how it ended.
struct Server {
    requests: mpsc::UnboundedReceiver<Request>,
    log: Arc<Log>,
    /// The errors `accept` returned before it returned `None`.
    done: tokio::task::JoinHandle<Vec<String>>,
}

impl Server {
    async fn next(&mut self) -> Request {
        tokio::time::timeout(Duration::from_secs(5), self.requests.recv()).await.expect("no request in 5 s").expect("the connection ended")
    }
}

struct Client {
    io: DuplexStream,
    rbuf: BytesMut,
    dec: frame::Decoder,
    enc: hpack::Encoder,
    hdec: hpack::Decoder,
    /// What the server lets us send on the connection.
    conn_window: i64,
    sent: Vec<(u8, u32)>,
    got: Vec<(u8, u32)>,
}

fn start(max_streams: u32) -> (Client, Server) {
    let (ours, theirs) = tokio::io::duplex(PIPE);
    let log = Arc::new(Log::default());
    let (tx, requests) = mpsc::unbounded_channel();
    let for_server = log.clone();
    let done = tokio::spawn(async move {
        let mut errors = Vec::new();
        let mut conn = match Connection::handshake(theirs, max_streams, Some(for_server as Arc<dyn FrameLog>)).await {
            Ok(conn) => conn,
            Err(e) => return vec![format!("handshake: {e}")],
        };
        while let Some(next) = conn.accept().await {
            match next {
                Ok(request) => {
                    let _ = tx.send(request);
                }
                Err(e) => errors.push(e.to_string()),
            }
        }
        errors
    });
    (client_on(ours), Server { requests, log, done })
}

fn client_on(io: DuplexStream) -> Client {
    Client {
        io,
        rbuf: BytesMut::new(),
        dec: frame::Decoder::new(1 << 20, 1 << 24),
        enc: hpack::Encoder::new(),
        hdec: hpack::Decoder::new(4096),
        conn_window: 65_535,
        sent: Vec::new(),
        got: Vec::new(),
    }
}

/// A connection past its beginning: our preface and SETTINGS written, the server's
/// SETTINGS, WINDOW_UPDATE and ACK read.
async fn connected(max_streams: u32, settings: &[(u16, u32)]) -> (Client, Server) {
    let (mut c, s) = start(max_streams);
    c.write(PREFACE).await;
    c.send(Frame::Settings { ack: false, values: settings.to_vec() }).await;
    assert!(matches!(c.expect().await, Frame::Settings { ack: false, .. }));
    match c.expect().await {
        Frame::WindowUpdate { stream: 0, increment } => c.conn_window += i64::from(increment),
        other => panic!("{other:?}"),
    }
    assert_eq!(c.expect().await, Frame::Settings { ack: true, values: vec![] });
    (c, s)
}

fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn pairs(headers: &[Header]) -> Vec<(&str, &str)> {
    headers.iter().map(|h| (h.name.as_str(), std::str::from_utf8(&h.value).unwrap())).collect()
}

fn headers(list: &[(&str, &str)]) -> Vec<Header> {
    list.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect()
}

const GET: [(&str, &str); 4] = [(":method", "GET"), (":scheme", "https"), (":authority", "example.test"), (":path", "/")];
const POST: [(&str, &str); 4] = [(":method", "POST"), (":scheme", "https"), (":authority", "example.test"), (":path", "/up")];

impl Client {
    async fn write(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("the server closed the connection");
    }

    /// Writes without minding a server that has stopped listening; false when it has.
    async fn try_write(&mut self, bytes: &[u8]) -> bool {
        matches!(tokio::time::timeout(Duration::from_millis(100), self.io.write_all(bytes)).await, Ok(Ok(())))
    }

    async fn send(&mut self, frame: Frame) {
        let mut out = BytesMut::new();
        frame.encode(&mut out);
        self.sent.push((frame.kind(), frame.stream()));
        self.write(&out).await;
    }

    fn block(&mut self, fields: &[(&str, &str)]) -> Bytes {
        let mut out = BytesMut::new();
        self.enc.encode(fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())), &mut out);
        out.freeze()
    }

    async fn request(&mut self, stream: u32, fields: &[(&str, &str)], end_stream: bool) {
        let fragment = self.block(fields);
        self.send(Frame::Headers { stream, fragment, end_stream, end_headers: true, priority: None, padding: 0 }).await;
    }

    async fn data(&mut self, stream: u32, data: &[u8], end_stream: bool) {
        self.conn_window -= data.len() as i64;
        assert!(self.conn_window >= 0, "the test itself overran the connection window");
        self.send(Frame::Data { stream, data: Bytes::copy_from_slice(data), end_stream, padding: 0 }).await;
    }

    /// The next frame; `None` when the server has closed the connection.
    async fn read(&mut self) -> Option<Frame> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(decoded) = self.dec.decode(&mut self.rbuf).expect("the server sent a frame that cannot be read") {
                    self.got.push((decoded.kind, decoded.frame.stream()));
                    return Some(decoded.frame);
                }
                match self.io.read_buf(&mut self.rbuf).await {
                    Ok(0) | Err(_) => return None,
                    Ok(_) => {}
                }
            }
        })
        .await
        .expect("nothing from the server in 5 s")
    }

    async fn expect(&mut self) -> Frame {
        self.read().await.expect("the server closed the connection")
    }

    /// Nothing may come for a while.
    async fn silent(&mut self) {
        let mut probe = [0u8; 1];
        assert!(self.rbuf.is_empty(), "frames waiting: {:?}", self.rbuf);
        let got = tokio::time::timeout(Duration::from_millis(150), self.io.read(&mut probe)).await;
        assert!(got.is_err(), "the server sent something (or closed) when it had to wait");
    }

    fn fields(&mut self, fragment: &[u8]) -> Vec<(String, String)> {
        let fields = self.hdec.decode(fragment, 1 << 20).expect("the server's header block");
        fields.iter().map(|(n, v)| (String::from_utf8(n.to_vec()).unwrap(), String::from_utf8(v.to_vec()).unwrap())).collect()
    }

    /// The response head on `stream`: its fields and whether it ended the stream.
    async fn head(&mut self, stream: u32) -> (Vec<(String, String)>, bool) {
        match self.expect().await {
            Frame::Headers { stream: on, fragment, end_stream, end_headers: true, .. } if on == stream => (self.fields(&fragment), end_stream),
            other => panic!("expected HEADERS on stream {stream}, got {other:?}"),
        }
    }

    /// Reads to the GOAWAY, which must be the last thing before the connection closes.
    /// Returns its last stream id, its code and how many frames came before it.
    async fn goaway(&mut self) -> (u32, u32, usize) {
        let mut before = 0;
        loop {
            match self.read().await {
                Some(Frame::GoAway { last_stream, code, .. }) => {
                    assert_eq!(self.read().await, None, "the connection stayed open after GOAWAY");
                    return (last_stream, code, before);
                }
                Some(_) => before += 1,
                None => panic!("closed without GOAWAY after {before} frames"),
            }
        }
    }
}

fn ok_head(respond: &mut Respond, end_stream: bool) {
    respond.send_head(200, headers(&[("content-type", "text/plain")]), end_stream).unwrap();
}

#[tokio::test]
async fn preface_and_settings_are_answered_with_our_settings_and_an_ack() {
    let (mut c, s) = start(7);
    // The server speaks first: its SETTINGS wait for nothing.
    assert_eq!(
        c.expect().await,
        Frame::Settings {
            ack: false,
            values: vec![
                (setting::MAX_CONCURRENT_STREAMS, 7),
                (setting::INITIAL_WINDOW_SIZE, RECV_STREAM_WINDOW),
                (setting::MAX_HEADER_LIST_SIZE, MAX_HEADER_LIST as u32)
            ]
        }
    );
    assert_eq!(c.expect().await, Frame::WindowUpdate { stream: 0, increment: RECV_CONN_WINDOW - 65_535 });
    c.silent().await;
    c.write(PREFACE).await;
    c.send(Frame::Settings { ack: false, values: vec![(setting::ENABLE_PUSH, 0)] }).await;
    assert_eq!(c.expect().await, Frame::Settings { ack: true, values: vec![] });
    drop(c);
    assert_eq!(s.done.await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn a_wrong_preface_fails_the_handshake() {
    let (mut c, s) = start(7);
    c.write(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n").await;
    let errors = s.done.await.unwrap();
    assert!(errors.len() == 1 && errors[0].starts_with("handshake: "), "{errors:?}");
}

#[tokio::test]
async fn the_first_frame_must_be_settings() {
    let (mut c, _s) = start(7);
    c.write(PREFACE).await;
    c.send(Frame::Ping { ack: false, opaque: [0; 8] }).await;
    assert_eq!(c.goaway().await.1, code::PROTOCOL_ERROR);
}

#[tokio::test]
async fn headers_arrive_in_the_order_sent_and_the_client_is_described() {
    let (mut c, mut s) = start(8);
    c.write(PREFACE).await;
    let settings = vec![(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144), (0x0a0a, 0)];
    c.send(Frame::Settings { ack: false, values: settings.clone() }).await;
    c.send(Frame::WindowUpdate { stream: 0, increment: 15_663_105 }).await;
    let low = Priority { exclusive: false, depends_on: 0, weight: 201 };
    c.send(Frame::Priority { stream: 3, priority: low }).await;
    c.send(Frame::Priority { stream: 5, priority: Priority { exclusive: false, depends_on: 3, weight: 1 } }).await;

    // Chrome's order of pseudo-headers; names twice, apart; a name that sorts first, last.
    let sent = [
        (":method", "GET"),
        (":authority", "example.test"),
        (":scheme", "https"),
        (":path", "/a?b=1"),
        ("x-b", "2"),
        ("cookie", "a=1"),
        ("x-a", "1"),
        ("cookie", "b=2"),
        ("x-b", "3"),
        ("accept", "*/*"),
    ];
    let urgent = Priority { exclusive: true, depends_on: 0, weight: 256 };
    let fragment = c.block(&sent);
    c.send(Frame::Headers { stream: 1, fragment, end_stream: true, end_headers: true, priority: Some(urgent), padding: 0 }).await;

    let request = s.next().await;
    assert_eq!(request.stream, 1);
    assert_eq!(pairs(&request.headers), sent);
    assert_eq!(
        *request.client,
        ClientH2 {
            settings,
            window_update: Some(15_663_105),
            priorities: vec![(3, low), (5, Priority { exclusive: false, depends_on: 3, weight: 1 })],
            headers_priority: Some(urgent),
            pseudo_order: vec![":method".into(), ":authority".into(), ":scheme".into(), ":path".into()],
        }
    );
    assert!(request.body.is_end_stream());

    // What the client says later does not change what it said with its first request.
    c.send(Frame::WindowUpdate { stream: 0, increment: 5 }).await;
    c.request(7, &[(":path", "/"), (":method", "GET"), (":scheme", "https")], true).await;
    let second = s.next().await;
    assert_eq!(pairs(&second.headers), [(":path", "/"), (":method", "GET"), (":scheme", "https")]);
    assert!(Arc::ptr_eq(&request.client, &second.client));
}

#[tokio::test]
async fn a_header_block_in_three_frames_is_one_request_and_keeps_the_table() {
    let (mut c, mut s) = connected(8, &[]).await;
    // Literals with indexing, so that the second request can only be read with the table
    // the first one built: 0x40, name, value.
    let mut block = b"\x82\x87\x84".to_vec();
    block.extend_from_slice(b"\x40\x05x-one\x011\x40\x05x-two\x012");
    let (a, rest) = block.split_at(10);
    let (b, d) = rest.split_at(7);
    c.send(Frame::Headers { stream: 1, fragment: Bytes::copy_from_slice(a), end_stream: true, end_headers: false, priority: None, padding: 0 }).await;
    c.send(Frame::Continuation { stream: 1, fragment: Bytes::copy_from_slice(b), end_headers: false }).await;
    c.send(Frame::Continuation { stream: 1, fragment: Bytes::copy_from_slice(d), end_headers: true }).await;
    let first = s.next().await;
    assert_eq!(pairs(&first.headers)[3..], [("x-one", "1"), ("x-two", "2")]);

    // :method GET, :scheme https, :path /, then the two table entries, newest first.
    c.send(Frame::Headers { stream: 3, fragment: Bytes::from_static(b"\x82\x87\x84\xbe\xbf"), end_stream: true, end_headers: true, priority: None, padding: 0 })
        .await;
    let second = s.next().await;
    assert_eq!(pairs(&second.headers), [(":method", "GET"), (":scheme", "https"), (":path", "/"), ("x-two", "2"), ("x-one", "1")]);

    // The log has the block's fields on its HEADERS frame, and the CONTINUATIONs after it.
    let events = s.log.0.lock().unwrap();
    let incoming: Vec<&FrameEvent> = events.iter().filter(|e| e.dir == Dir::In && e.stream == 1 && !matches!(e.detail, Detail::State(_))).collect();
    assert_eq!(incoming.iter().map(|e| (e.kind, e.length)).collect::<Vec<_>>(), [(HEADERS, 10), (CONTINUATION, 7), (CONTINUATION, d.len() as u32)]);
    match &incoming[0].detail {
        Detail::Headers { fields, priority: None, end_stream: true } => assert_eq!(*fields, first.headers),
        other => panic!("{other:?}"),
    }
    assert_eq!(incoming[0].flags, flag::END_STREAM);
}

#[tokio::test]
async fn a_request_body_of_1_mib_arrives_whole_within_our_windows() {
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &POST, false).await;
    let request = s.next().await;
    assert!(!request.body.is_end_stream());
    let reader = tokio::spawn(async move {
        let mut body = request.body;
        let mut all = Vec::new();
        while let Some(piece) = body.data().await {
            all.extend_from_slice(&piece.unwrap());
        }
        assert!(body.is_end_stream());
        (all, request.respond)
    });

    let body = noise(1024 * 1024);
    let mut stream_window = i64::from(RECV_STREAM_WINDOW);
    let (mut at, mut updates) = (0, 0);
    while at < body.len() {
        let n = (body.len() - at).min(16_384).min(stream_window as usize).min(c.conn_window as usize);
        if n == 0 {
            // Out of window: the server must give some back as the body is taken.
            match c.expect().await {
                Frame::WindowUpdate { stream: 0, increment } => c.conn_window += i64::from(increment),
                Frame::WindowUpdate { stream: 1, increment } => stream_window += i64::from(increment),
                other => panic!("{other:?}"),
            }
            updates += 1;
            continue;
        }
        c.data(1, &body[at..at + n], at + n == body.len()).await;
        stream_window -= n as i64;
        at += n;
    }
    let (all, _respond) = reader.await.unwrap();
    assert!(all == body, "{} bytes arrived", all.len());
    assert!(updates >= 3, "1 MiB went through a {RECV_STREAM_WINDOW} byte window with {updates} updates");
    assert!(stream_window <= i64::from(RECV_STREAM_WINDOW) && c.conn_window <= i64::from(RECV_CONN_WINDOW));
}

#[tokio::test]
async fn a_client_that_overruns_our_windows_is_stopped() {
    // The stream's window: that stream is reset, the connection goes on.
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &POST, false).await;
    let mut request = s.next().await;
    let chunk = vec![0u8; 16_384];
    for _ in 0..RECV_STREAM_WINDOW / 16_384 {
        c.data(1, &chunk, false).await;
    }
    c.data(1, b"x", false).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 1, code: code::FLOW_CONTROL_ERROR });
    assert!(matches!(request.body.data().await, Some(Err(_))));
    c.send(Frame::Ping { ack: false, opaque: [1; 8] }).await;
    assert_eq!(c.expect().await, Frame::Ping { ack: true, opaque: [1; 8] });

    // The connection's window: nobody reads the bodies, four streams fill it, one byte more ends it.
    let (mut c, mut s) = connected(8, &[]).await;
    let mut held = Vec::new();
    for stream in [1, 3, 5, 7] {
        c.request(stream, &POST, false).await;
        held.push(s.next().await);
        for _ in 0..RECV_STREAM_WINDOW / 16_384 {
            c.send(Frame::Data { stream, data: Bytes::from(chunk.clone()), end_stream: false, padding: 0 }).await;
        }
    }
    c.request(9, &POST, false).await;
    c.send(Frame::Data { stream: 9, data: Bytes::from_static(b"x"), end_stream: false, padding: 0 }).await;
    let (last, code, _) = c.goaway().await;
    assert_eq!((last, code), (9, code::FLOW_CONTROL_ERROR));
    for mut request in held {
        // What had arrived is gone with the connection: the body ends in an error.
        let mut failed = false;
        while let Some(piece) = request.body.data().await {
            failed |= piece.is_err();
            if failed {
                break;
            }
        }
        assert!(failed);
    }
}

/// A body nobody takes for a while (its exchange is held at a breakpoint) fills its own
/// stream's window and none of the connection's: other streams go on. Nothing is given
/// back twice once the parked bodies are taken after all.
#[tokio::test]
async fn a_parked_body_is_not_counted_against_the_connections_window() {
    let (mut c, mut s) = connected(8, &[]).await;
    let chunk = vec![0u8; 16_384];
    let per_stream = (RECV_STREAM_WINDOW / 16_384) as usize * 16_384;
    // Four streams, each filled to its window: without parking, that is the whole
    // connection's window (see `a_client_that_overruns_our_windows_is_stopped`).
    let mut parked = Vec::new();
    for (nth, stream) in [1, 3, 5, 7].into_iter().enumerate() {
        c.request(stream, &POST, false).await;
        let mut request = s.next().await;
        // One of them was parked with its body already there, the others before it came.
        if nth > 0 {
            request.body.park(true);
        }
        for _ in 0..per_stream / 16_384 {
            c.send(Frame::Data { stream, data: Bytes::from(chunk.clone()), end_stream: false, padding: 0 }).await;
        }
        if nth == 0 {
            // The server has it all before it is parked: a PING comes back after the DATA.
            c.send(Frame::Ping { ack: false, opaque: [9; 8] }).await;
            while c.expect().await != (Frame::Ping { ack: true, opaque: [9; 8] }) {}
            request.body.park(true);
        }
        parked.push(request);
    }
    // A fifth stream sends a whole stream window more, and is read: the connection lives.
    c.request(9, &POST, false).await;
    let mut ninth = s.next().await;
    for _ in 0..per_stream / 16_384 {
        c.send(Frame::Data { stream: 9, data: Bytes::from(chunk.clone()), end_stream: false, padding: 0 }).await;
    }
    c.send(Frame::Data { stream: 9, data: Bytes::new(), end_stream: true, padding: 0 }).await;
    let mut got = 0;
    while let Some(piece) = ninth.body.data().await {
        got += piece.expect("the connection was ended: the parked bodies were counted against it").len();
    }
    assert_eq!(got, per_stream);
    // The parked bodies are whole, and taking them gives nothing back a second time.
    for request in &mut parked {
        request.body.park(false);
    }
    for (stream, request) in [1, 3, 5, 7].into_iter().zip(&mut parked) {
        c.send(Frame::Data { stream, data: Bytes::new(), end_stream: true, padding: 0 }).await;
        let mut got = 0;
        while let Some(piece) = request.body.data().await {
            got += piece.unwrap().len();
        }
        assert_eq!(got, per_stream, "stream {stream}");
    }
    c.send(Frame::Ping { ack: false, opaque: [1; 8] }).await;
    let mut given_back: u64 = 0;
    loop {
        match c.expect().await {
            Frame::WindowUpdate { stream: 0, increment } => given_back += u64::from(increment),
            Frame::Ping { ack: true, opaque } if opaque == [1; 8] => break,
            _ => {}
        }
    }
    let sent = 5 * per_stream as u64;
    assert!(given_back <= sent && sent - given_back < u64::from(RECV_CONN_WINDOW / 2), "{given_back} bytes of connection window given back for {sent} sent");
}

#[tokio::test]
async fn padding_and_data_nobody_reads_are_given_back_to_the_connection_window() {
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &POST, false).await;
    let request = s.next().await;
    let mut respond = request.respond;
    // The answer is complete and the body is let go of: the stream is reset with NO_ERROR.
    ok_head(&mut respond, true);
    drop(request.body);
    assert_eq!(c.head(1).await.1, true);
    assert_eq!(c.expect().await, Frame::RstStream { stream: 1, code: code::NO_ERROR });
    // A client that had not seen that yet sends on, three times the connection's window,
    // most of it padding: all of it has to come back, or the connection would be stuck.
    let total = 3 * RECV_CONN_WINDOW as usize;
    let mut sent = 0;
    while sent < total {
        if c.conn_window < 2_000 {
            match c.expect().await {
                Frame::WindowUpdate { stream: 0, increment } => c.conn_window += i64::from(increment),
                other => panic!("{other:?}"),
            }
            continue;
        }
        c.conn_window -= 1_256;
        c.send(Frame::Data { stream: 1, data: Bytes::from(vec![7u8; 1_000]), end_stream: false, padding: 256 }).await;
        sent += 1_256;
    }
    // And the connection is as good as before.
    c.request(3, &GET, true).await;
    let three = s.next().await;
    assert_eq!(three.stream, 3);
}

#[tokio::test]
async fn a_response_body_of_1_mib_never_exceeds_the_clients_windows() {
    let (mut c, mut s) = connected(8, &[(setting::INITIAL_WINDOW_SIZE, 100_000)]).await;
    c.request(1, &GET, true).await;
    let request = s.next().await;
    let body = noise(1024 * 1024);
    let to_send = body.clone();
    let sender = tokio::spawn(async move {
        let mut respond = request.respond;
        ok_head(&mut respond, false);
        for piece in to_send.chunks(40_000) {
            respond.send_data(Bytes::copy_from_slice(piece), false).unwrap();
            respond.sent().await.unwrap();
        }
        respond.send_data(Bytes::new(), true).unwrap();
        respond.sent().await.unwrap();
    });

    assert_eq!(c.head(1).await, (vec![(":status".to_string(), "200".to_string()), ("content-type".to_string(), "text/plain".to_string())], false));
    let (mut granted_stream, mut granted_conn) = (100_000usize, 65_535usize);
    let mut got = Vec::new();
    let mut stalls = Vec::new();
    let mut ended = false;
    while !ended {
        if got.len() == granted_stream.min(granted_conn) {
            // Exactly at the limit the server waits, however long.
            c.silent().await;
            stalls.push(got.len());
            if granted_conn <= granted_stream {
                c.send(Frame::WindowUpdate { stream: 0, increment: 1 << 21 }).await;
                granted_conn += 1 << 21;
            } else {
                c.send(Frame::WindowUpdate { stream: 1, increment: 400_000 }).await;
                granted_stream += 400_000;
            }
        }
        match c.expect().await {
            Frame::Data { stream: 1, data, end_stream, padding: 0 } => {
                assert!(data.len() <= 16_384, "a frame of {} bytes", data.len());
                got.extend_from_slice(&data);
                ended = end_stream;
                assert!(got.len() <= granted_stream && got.len() <= granted_conn, "{} bytes sent into a window of {granted_stream}/{granted_conn}", got.len());
            }
            other => panic!("{other:?}"),
        }
    }
    sender.await.unwrap();
    assert!(got == body);
    assert_eq!(stalls, [65_535, 100_000, 500_000, 900_000]);
}

#[tokio::test]
async fn a_settings_change_of_the_initial_window_adjusts_open_streams() {
    let (mut c, mut s) = connected(8, &[(setting::INITIAL_WINDOW_SIZE, 10)]).await;
    c.request(1, &GET, true).await;
    let mut respond = s.next().await.respond;
    ok_head(&mut respond, false);
    respond.send_data(Bytes::from(vec![b'x'; 100]), true).unwrap();
    c.head(1).await;
    let len = |frame: Frame| match frame {
        Frame::Data { stream: 1, data, end_stream, .. } => (data.len(), end_stream),
        other => panic!("{other:?}"),
    };
    assert_eq!(len(c.expect().await), (10, false));
    c.silent().await;
    // 10 → 50: forty more may go.
    c.send(Frame::Settings { ack: false, values: vec![(setting::INITIAL_WINDOW_SIZE, 50)] }).await;
    assert_eq!(c.expect().await, Frame::Settings { ack: true, values: vec![] });
    assert_eq!(len(c.expect().await), (40, false));
    c.silent().await;
    // 50 → 20: the stream's window is now 30 below zero.
    c.send(Frame::Settings { ack: false, values: vec![(setting::INITIAL_WINDOW_SIZE, 20)] }).await;
    assert_eq!(c.expect().await, Frame::Settings { ack: true, values: vec![] });
    c.silent().await;
    c.send(Frame::WindowUpdate { stream: 1, increment: 30 }).await;
    c.silent().await;
    c.send(Frame::WindowUpdate { stream: 1, increment: 10 }).await;
    assert_eq!(len(c.expect().await), (10, false));
    c.silent().await;
    c.send(Frame::WindowUpdate { stream: 1, increment: 1_000 }).await;
    assert_eq!(len(c.expect().await), (40, true));
    respond.sent().await.unwrap();
}

#[tokio::test]
async fn windows_cannot_be_pushed_past_their_largest_size() {
    // A stream's, by WINDOW_UPDATE: that stream is reset.
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &GET, true).await;
    let held = s.next().await;
    c.send(Frame::WindowUpdate { stream: 1, increment: 0x7fff_ffff }).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 1, code: code::FLOW_CONTROL_ERROR });
    held.respond.cancelled().await;
    // A WINDOW_UPDATE of nothing on a stream: that stream.
    c.request(3, &GET, true).await;
    let _held = s.next().await;
    c.send(Frame::WindowUpdate { stream: 3, increment: 0 }).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 3, code: code::PROTOCOL_ERROR });
    // The connection's: the connection ends.
    c.send(Frame::WindowUpdate { stream: 0, increment: 0x7fff_ffff }).await;
    assert_eq!(c.goaway().await.1, code::FLOW_CONTROL_ERROR);

    // A stream's, by SETTINGS: 65,535 + (2^31-1 - 65,535) is the largest; ten more is past it.
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &GET, true).await;
    let _held = s.next().await;
    c.send(Frame::WindowUpdate { stream: 1, increment: 0x7fff_ffff - 65_535 }).await;
    c.send(Frame::Settings { ack: false, values: vec![(setting::INITIAL_WINDOW_SIZE, 65_545)] }).await;
    assert_eq!(c.goaway().await.1, code::FLOW_CONTROL_ERROR);

    // An initial window that is itself too large, and a WINDOW_UPDATE of nothing on the connection.
    let (mut c, _s) = connected(8, &[]).await;
    c.send(Frame::Settings { ack: false, values: vec![(setting::INITIAL_WINDOW_SIZE, 0x8000_0000)] }).await;
    assert_eq!(c.goaway().await.1, code::FLOW_CONTROL_ERROR);
    let (mut c, _s) = connected(8, &[]).await;
    c.send(Frame::WindowUpdate { stream: 0, increment: 0 }).await;
    assert_eq!(c.goaway().await.1, code::PROTOCOL_ERROR);
}

#[tokio::test]
async fn uploads_and_downloads_at_once_on_several_streams_do_not_deadlock() {
    const STREAMS: u32 = 5;
    const SIZE: usize = 700_000;
    let (mut c, mut s) = connected(8, &[(setting::INITIAL_WINDOW_SIZE, 70_000)]).await;
    // The server echoes every stream: what it reads goes straight back.
    let echo = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..STREAMS {
            let request = s.next().await;
            tasks.push(tokio::spawn(async move {
                let (mut body, mut respond) = (request.body, request.respond);
                ok_head(&mut respond, false);
                while let Some(piece) = body.data().await {
                    respond.send_data(piece.unwrap(), false).unwrap();
                    respond.sent().await.unwrap();
                }
                respond.send_data(Bytes::new(), true).unwrap();
                respond.sent().await.unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        s
    });

    let ids: Vec<u32> = (0..STREAMS).map(|i| 2 * i + 1).collect();
    let bodies: Vec<Vec<u8>> = ids.iter().map(|id| noise(SIZE + *id as usize)).collect();
    for id in &ids {
        c.request(*id, &POST, false).await;
    }
    // Per stream: how far the upload is, what the server lets us send, what came back,
    // what we let the server send, whether the response has ended.
    let mut up = vec![0usize; ids.len()];
    let mut send_window = vec![i64::from(RECV_STREAM_WINDOW); ids.len()];
    let mut down: Vec<Vec<u8>> = vec![Vec::new(); ids.len()];
    let mut recv_window = vec![70_000i64; ids.len()];
    let mut ended = vec![false; ids.len()];
    let mut conn_recv_window = 65_535i64;
    let mut conn_given_back = 0u64;
    let slot = |stream: u32| (stream as usize - 1) / 2;
    let finished = tokio::time::timeout(Duration::from_secs(30), async {
        while ended.iter().any(|e| !e) {
            // Send what the windows allow, one frame per stream in turn.
            let mut wrote = false;
            for (i, id) in ids.iter().enumerate() {
                let n = (bodies[i].len() - up[i]).min(8_000).min(send_window[i].max(0) as usize).min(c.conn_window.max(0) as usize);
                if n > 0 {
                    c.data(*id, &bodies[i][up[i]..up[i] + n], up[i] + n == bodies[i].len()).await;
                    up[i] += n;
                    send_window[i] -= n as i64;
                    wrote = true;
                }
            }
            // Read one frame when there is one, or when there is nothing else to do.
            let frame = if wrote {
                match tokio::time::timeout(Duration::from_millis(1), c.read()).await {
                    Ok(frame) => frame,
                    Err(_) => continue,
                }
            } else {
                c.read().await
            };
            match frame.expect("the server closed the connection") {
                Frame::Headers { .. } => {}
                Frame::WindowUpdate { stream: 0, increment } => {
                    c.conn_window += i64::from(increment);
                    conn_given_back += u64::from(increment);
                }
                Frame::WindowUpdate { stream, increment } => send_window[slot(stream)] += i64::from(increment),
                Frame::Data { stream, data, end_stream, .. } => {
                    let i = slot(stream);
                    recv_window[i] -= data.len() as i64;
                    conn_recv_window -= data.len() as i64;
                    assert!(recv_window[i] >= 0 && conn_recv_window >= 0, "the server overran a window: {} / {conn_recv_window}", recv_window[i]);
                    down[i].extend_from_slice(&data);
                    ended[i] = end_stream;
                    // Give back in small steps, so that the server is often at the limit.
                    if recv_window[i] < 20_000 && !end_stream {
                        c.send(Frame::WindowUpdate { stream, increment: 50_000 }).await;
                        recv_window[i] += 50_000;
                    }
                    if conn_recv_window < 30_000 {
                        c.send(Frame::WindowUpdate { stream: 0, increment: 35_000 }).await;
                        conn_recv_window += 35_000;
                    }
                }
                other => panic!("{other:?}"),
            }
        }
    })
    .await;
    assert!(finished.is_ok(), "stuck: uploaded {up:?}, downloaded {:?}", down.iter().map(Vec::len).collect::<Vec<_>>());
    for (i, body) in bodies.iter().enumerate() {
        assert!(down[i] == *body, "stream {} got {} of {} bytes back", ids[i], down[i].len(), body.len());
    }
    // The connection's window came back as the bodies were taken: all but what is below
    // the step in which it is given back.
    let sent: u64 = bodies.iter().map(|b| b.len() as u64).sum();
    assert!(sent - conn_given_back < u64::from(RECV_CONN_WINDOW), "{conn_given_back} of {sent} given back");
    let s = echo.await.unwrap();
    for id in &ids {
        assert_eq!(s.log.states(*id), ["open", "half_closed_remote", "closed"]);
    }
}

#[tokio::test]
async fn ping_is_answered_and_an_answer_is_not() {
    let (mut c, _s) = connected(8, &[]).await;
    c.send(Frame::Ping { ack: false, opaque: *b"geist!!!" }).await;
    assert_eq!(c.expect().await, Frame::Ping { ack: true, opaque: *b"geist!!!" });
    c.send(Frame::Ping { ack: true, opaque: [9; 8] }).await;
    c.send(Frame::Unknown { kind: 0x7b, flags: 0xff, stream: 0, payload: Bytes::from_static(b"an extension we do not know") }).await;
    c.silent().await;
}

#[tokio::test]
async fn rst_stream_ends_that_stream_only() {
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &POST, false).await;
    c.request(3, &POST, false).await;
    let (mut one, mut three) = (s.next().await, s.next().await);
    c.data(1, b"part", false).await;
    assert_eq!(&one.body.data().await.unwrap().unwrap()[..], b"part");
    c.send(Frame::RstStream { stream: 1, code: code::CANCEL }).await;

    one.respond.cancelled().await;
    let error = one.body.data().await.expect("a reset is not the end of a body").unwrap_err();
    assert!(error.to_string().contains("CANCEL"), "{error}");
    assert!(!one.body.is_end_stream());
    assert!(one.respond.send_head(200, Vec::new(), true).is_err());
    assert!(one.respond.sent().await.is_ok(), "nothing was queued, so nothing was lost");

    // The other stream is as it was.
    c.data(3, b"whole", true).await;
    assert_eq!(&three.body.data().await.unwrap().unwrap()[..], b"whole");
    assert!(three.body.data().await.is_none());
    ok_head(&mut three.respond, true);
    assert_eq!(c.head(3).await.1, true);
    // A reset of a stream that is already over is nothing.
    c.send(Frame::RstStream { stream: 3, code: code::CANCEL }).await;
    c.send(Frame::RstStream { stream: 1, code: code::CANCEL }).await;
    c.silent().await;
    assert_eq!(s.log.states(1), ["open", "closed"]);
    assert_eq!(s.log.states(3), ["open", "half_closed_remote", "closed"]);

    // A reset while a response waits for window: what was queued is lost, and said to be.
    let (mut c, mut s) = connected(8, &[(setting::INITIAL_WINDOW_SIZE, 0)]).await;
    c.request(1, &GET, true).await;
    let mut respond = s.next().await.respond;
    ok_head(&mut respond, false);
    respond.send_data(Bytes::from_static(b"never leaves"), true).unwrap();
    c.head(1).await;
    c.send(Frame::RstStream { stream: 1, code: code::CANCEL }).await;
    assert!(respond.sent().await.is_err());
}

#[tokio::test]
async fn stream_ids_must_rise_and_be_odd() {
    // Even.
    let (mut c, _s) = connected(8, &[]).await;
    c.request(2, &GET, true).await;
    assert_eq!(c.goaway().await.1, code::PROTOCOL_ERROR);

    // Backwards: a stream that was never opened, below one that was.
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(5, &GET, true).await;
    let _five = s.next().await;
    c.request(3, &GET, true).await;
    let (last, code, _) = c.goaway().await;
    assert_eq!((last, code), (5, code::PROTOCOL_ERROR));
    let errors = s.done.await.unwrap();
    assert!(errors.len() == 1 && errors[0].contains("PROTOCOL_ERROR"), "{errors:?}");

    // The same id again, after it is done.
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &GET, true).await;
    ok_head(&mut s.next().await.respond, true);
    c.head(1).await;
    c.request(1, &GET, true).await;
    assert_eq!(c.goaway().await.1, code::PROTOCOL_ERROR);

    // DATA, RST_STREAM and WINDOW_UPDATE on a stream that was never opened.
    for frame in [
        Frame::Data { stream: 1, data: Bytes::from_static(b"x"), end_stream: false, padding: 0 },
        Frame::RstStream { stream: 1, code: code::CANCEL },
        Frame::WindowUpdate { stream: 1, increment: 1 },
    ] {
        let (mut c, _s) = connected(8, &[]).await;
        c.send(frame).await;
        assert_eq!(c.goaway().await.1, code::PROTOCOL_ERROR);
    }
}

#[tokio::test]
async fn streams_beyond_the_cap_are_refused() {
    let (mut c, mut s) = connected(2, &[]).await;
    c.request(1, &GET, true).await;
    c.request(3, &GET, false).await;
    c.request(5, &[(":method", "GET"), (":scheme", "https"), (":path", "/"), ("x-kept", "in the table")], true).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 5, code: code::REFUSED_STREAM });
    let (mut one, _three) = (s.next().await, s.next().await);
    assert_eq!((one.stream, _three.stream), (1, 3));
    // One ends: there is room for another.
    ok_head(&mut one.respond, true);
    assert_eq!(c.head(1).await.1, true);
    c.request(7, &GET, true).await;
    let seven = s.next().await;
    assert_eq!(seven.stream, 7);
    c.request(9, &GET, true).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 9, code: code::REFUSED_STREAM });
}

#[tokio::test]
async fn trailers_go_both_ways() {
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &POST, false).await;
    c.data(1, b"call", false).await;
    let fragment = c.block(&[("x-checksum", "abc"), ("x-checksum", "def")]);
    c.send(Frame::Headers { stream: 1, fragment, end_stream: true, end_headers: true, priority: None, padding: 0 }).await;
    let mut request = s.next().await;
    assert_eq!(&request.body.data().await.unwrap().unwrap()[..], b"call");
    assert!(request.body.data().await.is_none());
    assert_eq!(pairs(&request.body.trailers()), [("x-checksum", "abc"), ("x-checksum", "def")]);
    assert!(request.body.is_end_stream());

    ok_head(&mut request.respond, false);
    request.respond.send_data(Bytes::from_static(b"ok"), false).unwrap();
    request.respond.send_trailers(headers(&[("grpc-status", "0"), ("grpc-message", "fine")])).unwrap();
    request.respond.sent().await.unwrap();
    assert_eq!(c.head(1).await.1, false);
    assert_eq!(c.expect().await, Frame::Data { stream: 1, data: Bytes::from_static(b"ok"), end_stream: false, padding: 0 });
    let (trailers, end) = c.head(1).await;
    assert_eq!((trailers, end), (vec![("grpc-status".to_string(), "0".to_string()), ("grpc-message".to_string(), "fine".to_string())], true));
    // After the end nothing more can be sent.
    assert!(request.respond.send_data(Bytes::from_static(b"more"), true).is_err());

    // Trailers that do not end the stream are no trailers.
    c.request(3, &POST, false).await;
    let _three = s.next().await;
    let fragment = c.block(&[("x-late", "1")]);
    c.send(Frame::Headers { stream: 3, fragment, end_stream: false, end_headers: true, priority: None, padding: 0 }).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 3, code: code::PROTOCOL_ERROR });
}

#[tokio::test]
async fn a_request_that_is_not_one_resets_its_stream_and_nothing_else() {
    let (mut c, mut s) = connected(8, &[]).await;
    let bad: [&[(&str, &str)]; 9] = [
        &[(":scheme", "https"), (":path", "/")],
        &[(":method", "GET"), (":path", "/")],
        &[(":method", "GET"), (":scheme", "https")],
        &[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":method", "POST")],
        &[(":method", "GET"), (":scheme", "https"), ("x-early", "1"), (":path", "/")],
        &[(":method", "GET"), (":scheme", "https"), (":path", "/"), ("X-Upper", "1")],
        &[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":status", "200")],
        &[(":method", "GET"), (":scheme", "https"), (":path", "no-slash")],
        &[(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "a@evil.test")],
    ];
    let mut stream = 1;
    for fields in bad {
        c.request(stream, fields, true).await;
        assert_eq!(c.expect().await, Frame::RstStream { stream, code: code::PROTOCOL_ERROR }, "{fields:?}");
        stream += 2;
    }
    // A value with a line break in it, which no HTTP/1 site must ever be sent.
    c.request(stream, &[(":method", "GET"), (":scheme", "https"), (":path", "/"), ("x-split", "a\r\nb: c")], true).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream, code: code::PROTOCOL_ERROR });
    // None of them was a request, and the next one is.
    c.request(stream + 2, &GET, true).await;
    let good = s.next().await;
    assert_eq!(good.stream, stream + 2);
    // A stream that depends on itself.
    let fragment = c.block(&GET);
    let itself = Priority { exclusive: false, depends_on: stream + 4, weight: 16 };
    c.send(Frame::Headers { stream: stream + 4, fragment, end_stream: true, end_headers: true, priority: Some(itself), padding: 0 }).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: stream + 4, code: code::PROTOCOL_ERROR });
}

#[tokio::test]
async fn a_respond_dropped_unfinished_resets_the_stream() {
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &POST, false).await;
    let mut request = s.next().await;
    ok_head(&mut request.respond, false);
    c.head(1).await;
    drop(request.respond);
    assert_eq!(c.expect().await, Frame::RstStream { stream: 1, code: code::CANCEL });
    assert!(matches!(request.body.data().await, Some(Err(_))));
    // The client may not have seen that yet: its frames for the stream are let pass.
    c.data(1, b"late", false).await;
    let fragment = c.block(&[("x-late", "1")]);
    c.send(Frame::Headers { stream: 1, fragment, end_stream: true, end_headers: true, priority: None, padding: 0 }).await;
    c.silent().await;

    // An explicit reset says why.
    c.request(3, &GET, true).await;
    s.next().await.respond.reset(code::INTERNAL_ERROR);
    assert_eq!(c.expect().await, Frame::RstStream { stream: 3, code: code::INTERNAL_ERROR });
    assert_eq!(s.log.states(3), ["half_closed_remote", "closed"]);

    // A request nobody takes up at all.
    c.request(5, &GET, true).await;
    drop(s.next().await);
    assert_eq!(c.expect().await, Frame::RstStream { stream: 5, code: code::CANCEL });
}

#[tokio::test]
async fn a_client_that_hangs_up_ends_everything_on_its_connection() {
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &POST, false).await;
    let mut request = s.next().await;
    drop(c);
    request.respond.cancelled().await;
    assert!(matches!(request.body.data().await, Some(Err(_))));
    assert!(request.respond.send_head(200, Vec::new(), true).is_err());
    assert_eq!(s.done.await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn after_the_clients_goaway_its_streams_finish_and_the_connection_ends() {
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &GET, true).await;
    let mut request = s.next().await;
    c.send(Frame::GoAway { last_stream: 0, code: code::NO_ERROR, debug: Bytes::new() }).await;
    c.silent().await;
    ok_head(&mut request.respond, false);
    request.respond.send_data(Bytes::from_static(b"bye"), true).unwrap();
    c.head(1).await;
    assert_eq!(c.expect().await, Frame::Data { stream: 1, data: Bytes::from_static(b"bye"), end_stream: true, padding: 0 });
    assert_eq!(c.read().await, None);
    assert_eq!(s.done.await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn a_continuation_flood_ends_the_connection() {
    // Frames without end and without content.
    let (mut c, s) = connected(8, &[]).await;
    c.send(Frame::Headers { stream: 1, fragment: Bytes::from_static(b"\x82"), end_stream: true, end_headers: false, priority: None, padding: 0 }).await;
    let mut empty = BytesMut::new();
    Frame::Continuation { stream: 1, fragment: Bytes::new(), end_headers: false }.encode(&mut empty);
    for _ in 0..100_000 {
        if !c.try_write(&empty).await {
            break;
        }
    }
    let (last, code, _) = c.goaway().await;
    assert_eq!((last, code), (0, code::ENHANCE_YOUR_CALM));
    assert_eq!(s.done.await.unwrap().len(), 1);

    // Frames full of bytes: no more than the cap is ever held.
    let (mut c, _s) = connected(8, &[]).await;
    c.send(Frame::Headers { stream: 1, fragment: Bytes::from_static(b"\x82"), end_stream: true, end_headers: false, priority: None, padding: 0 }).await;
    let mut full = BytesMut::new();
    Frame::Continuation { stream: 1, fragment: Bytes::from(vec![0u8; 16_384]), end_headers: false }.encode(&mut full);
    let mut written = 0;
    for _ in 0..1_000 {
        if !c.try_write(&full).await {
            break;
        }
        written += full.len();
    }
    assert_eq!(c.goaway().await.1, code::ENHANCE_YOUR_CALM);
    assert!(written <= MAX_HEADER_BLOCK + 4 * PIPE, "{written} bytes were taken");
}

#[tokio::test]
async fn a_header_bomb_ends_the_connection() {
    let (mut c, mut s) = connected(8, &[]).await;
    // An entry of 4,000 bytes in the table, then 16,000 references to it in one frame.
    let mut block = b"\x82\x87\x84".to_vec();
    block.extend_from_slice(b"\x40\x01a\x7f\xa1\x1e");
    block.extend_from_slice(&[b'x'; 4000]);
    c.send(Frame::Headers { stream: 1, fragment: Bytes::from(block), end_stream: true, end_headers: true, priority: None, padding: 0 }).await;
    assert_eq!(s.next().await.headers.len(), 4);
    c.send(Frame::Headers { stream: 3, fragment: Bytes::from(vec![0xbe; 16_000]), end_stream: true, end_headers: true, priority: None, padding: 0 }).await;
    let (last, code, _) = c.goaway().await;
    assert_eq!((last, code), (1, code::ENHANCE_YOUR_CALM));

    // A block that is not HPACK at all.
    let (mut c, _s) = connected(8, &[]).await;
    c.send(Frame::Headers { stream: 1, fragment: Bytes::from_static(b"\x80"), end_stream: true, end_headers: true, priority: None, padding: 0 }).await;
    assert_eq!(c.goaway().await.1, code::COMPRESSION_ERROR);
}

/// Writes `frame` again and again without reading a byte, then reads to the GOAWAY.
/// Returns how many frames the server had sent before it.
async fn flood_unread(frame: Frame) -> usize {
    let (mut c, _s) = connected(8, &[]).await;
    let mut bytes = BytesMut::new();
    frame.encode(&mut bytes);
    for _ in 0..200_000 {
        if !c.try_write(&bytes).await {
            break;
        }
    }
    let (_, code, before) = c.goaway().await;
    assert_eq!(code, code::ENHANCE_YOUR_CALM);
    before
}

#[tokio::test]
async fn a_ping_flood_nobody_reads_the_answers_of_ends_the_connection() {
    let answered = flood_unread(Frame::Ping { ack: false, opaque: [7; 8] }).await;
    // What was owed is capped: the pipe's worth that had left, and the cap that waited.
    assert!(answered <= PIPE / 17 + MAX_PENDING_CONTROL + 1, "{answered} answers were held");
}

#[tokio::test]
async fn a_settings_flood_nobody_reads_the_answers_of_ends_the_connection() {
    let answered = flood_unread(Frame::Settings { ack: false, values: vec![] }).await;
    assert!(answered <= PIPE / 9 + MAX_PENDING_CONTROL + 1, "{answered} answers were held");
}

#[tokio::test]
async fn a_flood_of_frames_for_streams_that_are_closed_ends_the_connection() {
    // Each is answered with RST_STREAM: owed frames like any other.
    let (mut c, mut s) = connected(8, &[]).await;
    c.request(1, &GET, true).await;
    ok_head(&mut s.next().await.respond, true);
    c.head(1).await;
    let mut bytes = BytesMut::new();
    Frame::Data { stream: 1, data: Bytes::new(), end_stream: false, padding: 0 }.encode(&mut bytes);
    for _ in 0..200_000 {
        if !c.try_write(&bytes).await {
            break;
        }
    }
    assert_eq!(c.goaway().await.1, code::ENHANCE_YOUR_CALM);
}

#[tokio::test]
async fn a_flood_of_streams_opened_and_reset_ends_the_connection() {
    let (mut c, mut s) = connected(8, &[]).await;
    let block = c.block(&GET);
    let mut opened = 0u32;
    for n in 0..RST_BURST + 2_000 {
        let stream = 2 * n + 1;
        let mut bytes = BytesMut::new();
        Frame::Headers { stream, fragment: block.clone(), end_stream: true, end_headers: true, priority: None, padding: 0 }.encode(&mut bytes);
        Frame::RstStream { stream, code: code::CANCEL }.encode(&mut bytes);
        if !c.try_write(&bytes).await {
            break;
        }
        opened += 1;
    }
    let (_, code, _) = c.goaway().await;
    assert_eq!(code, code::ENHANCE_YOUR_CALM);
    assert!(opened > RST_BURST);
    // No more requests were handed over than the budget allowed.
    let mut accepted = 0;
    while s.requests.recv().await.is_some() {
        accepted += 1;
    }
    assert!(accepted <= RST_BURST + 200, "{accepted}");
}

#[tokio::test]
async fn frames_that_may_not_be_end_the_connection() {
    let raw = |length: u32, kind: u8, flags: u8, stream: u32, payload: &[u8]| {
        let mut out = length.to_be_bytes()[1..].to_vec();
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
        out
    };
    let cases: Vec<(Vec<u8>, u32)> = vec![
        // Above the frame size we advertised (the default): by its header alone.
        (raw(16_385, DATA, 0, 1, b""), code::FRAME_SIZE_ERROR),
        (raw(7, PING, 0, 0, b"1234567"), code::FRAME_SIZE_ERROR),
        (raw(5, SETTINGS, 0, 0, b"\0\x04\0\0\0"), code::FRAME_SIZE_ERROR),
        (raw(8, PING, 0, 1, b"12345678"), code::PROTOCOL_ERROR),
        // PUSH_PROMISE from a client.
        (raw(5, frame::PUSH_PROMISE, flag::END_HEADERS, 1, b"\0\0\0\x02\x82"), code::PROTOCOL_ERROR),
        // ENABLE_PUSH = 2, MAX_FRAME_SIZE = 1.
        (raw(6, SETTINGS, 0, 0, b"\0\x02\0\0\0\x02"), code::PROTOCOL_ERROR),
        (raw(6, SETTINGS, 0, 0, b"\0\x05\0\0\0\x01"), code::PROTOCOL_ERROR),
        // A CONTINUATION that continues nothing; padding longer than the frame.
        (raw(0, CONTINUATION, flag::END_HEADERS, 1, b""), code::PROTOCOL_ERROR),
        (raw(2, HEADERS, flag::PADDED | flag::END_HEADERS, 1, b"\x09\x82"), code::PROTOCOL_ERROR),
    ];
    for (bytes, expected) in cases {
        let (mut c, s) = connected(8, &[]).await;
        c.write(&bytes).await;
        let (_, code, _) = c.goaway().await;
        assert_eq!(code, expected, "{bytes:?}");
        assert_eq!(s.done.await.unwrap().len(), 1);
    }
    // PRIORITY of a wrong size is that stream's error, not the connection's.
    let (mut c, _s) = connected(8, &[]).await;
    c.write(&raw(4, frame::PRIORITY, 0, 1, b"\0\0\0\0")).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 1, code: code::FRAME_SIZE_ERROR });
}

#[tokio::test]
async fn noise_after_the_preface_never_panics_the_server() {
    let mut state = 0x1234_5678_9abc_def1u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..300 {
        let (mut c, s) = start(4);
        c.write(PREFACE).await;
        let mut bytes = BytesMut::new();
        Frame::Settings { ack: false, values: vec![] }.encode(&mut bytes);
        // Frames with a sane length and everything else at random, so that most are read.
        for _ in 0..(next() % 40) {
            let len = (next() % 24) as usize;
            let kind = (next() % 11) as u8;
            let stream = if round % 3 == 0 { 0 } else { (next() % 6) as u32 };
            bytes.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
            bytes.extend_from_slice(&[kind, next() as u8]);
            bytes.extend_from_slice(&stream.to_be_bytes());
            bytes.extend((0..len).map(|_| next() as u8));
        }
        let _ = c.try_write(&bytes).await;
        drop(c);
        // A panic in the server's task would be the error here.
        let mut s = s;
        while s.requests.recv().await.is_some() {}
        s.done.await.expect("the server panicked");
    }
}

#[tokio::test]
async fn every_frame_in_and_out_reaches_the_log_in_wire_order() {
    let (mut c, mut s) = connected(8, &[(setting::INITIAL_WINDOW_SIZE, 70_000)]).await;
    c.request(1, &POST, false).await;
    c.send(Frame::Ping { ack: false, opaque: [3; 8] }).await;
    c.data(1, b"hello", true).await;
    let mut request = s.next().await;
    assert_eq!(&request.body.data().await.unwrap().unwrap()[..], b"hello");
    ok_head(&mut request.respond, false);
    request.respond.send_data(Bytes::from(vec![1u8; 40_000]), false).unwrap();
    request.respond.sent().await.unwrap();
    request.respond.send_trailers(headers(&[("x-end", "1")])).unwrap();
    request.respond.sent().await.unwrap();
    c.request(3, &GET, true).await;
    s.next().await.respond.reset(code::REFUSED_STREAM);
    c.send(Frame::WindowUpdate { stream: 0, increment: 1 }).await;
    c.send(Frame::Unknown { kind: 0x42, flags: 0, stream: 0, payload: Bytes::new() }).await;
    // A frame the server cannot let pass: the last thing in is this, the last out is GOAWAY.
    c.send(Frame::WindowUpdate { stream: 0, increment: 0 }).await;
    let (last, code, _) = c.goaway().await;
    assert_eq!((last, code), (3, code::PROTOCOL_ERROR));
    s.done.await.unwrap();

    assert_eq!(s.log.frames(Dir::In), c.sent);
    assert_eq!(s.log.frames(Dir::Out), c.got);
    let events = s.log.0.lock().unwrap();
    // What each kind of frame says about itself.
    let detail = |dir: Dir, kind: u8, nth: usize| {
        events.iter().filter(|e| e.dir == dir && e.kind == kind && !matches!(e.detail, Detail::State(_))).nth(nth).map(|e| (e.stream, e.flags, e.length, e.detail.clone())).unwrap()
    };
    assert_eq!(detail(Dir::In, SETTINGS, 0), (0, 0, 6, Detail::Settings { ack: false, values: vec![(setting::INITIAL_WINDOW_SIZE, 70_000)] }));
    assert_eq!(detail(Dir::Out, SETTINGS, 1), (0, flag::ACK, 0, Detail::Settings { ack: true, values: vec![] }));
    assert_eq!(detail(Dir::In, PING, 0), (0, 0, 8, Detail::Ping { ack: false, opaque: [3; 8] }));
    assert_eq!(detail(Dir::In, DATA, 0), (1, flag::END_STREAM, 5, Detail::Data { end_stream: true }));
    assert_eq!(detail(Dir::Out, DATA, 0), (1, 0, 16_384, Detail::Data { end_stream: false }));
    let (stream, flags, _, head) = detail(Dir::Out, HEADERS, 0);
    assert_eq!((stream, flags), (1, flag::END_HEADERS));
    assert_eq!(head, Detail::Headers { fields: headers(&[(":status", "200"), ("content-type", "text/plain")]), priority: None, end_stream: false });
    let (_, flags, _, trailers) = detail(Dir::Out, HEADERS, 1);
    assert_eq!((flags, trailers), (flag::END_HEADERS | flag::END_STREAM, Detail::Headers { fields: headers(&[("x-end", "1")]), priority: None, end_stream: true }));
    assert_eq!(detail(Dir::Out, frame::RST_STREAM, 0).3, Detail::RstStream { code: code::REFUSED_STREAM });
    assert_eq!(detail(Dir::In, frame::WINDOW_UPDATE, 0).3, Detail::WindowUpdate { increment: 1 });
    assert_eq!(detail(Dir::In, 0x42, 0).3, Detail::Unknown);
    match detail(Dir::Out, frame::GOAWAY, 0).3 {
        Detail::GoAway { last_stream: 3, code: code::PROTOCOL_ERROR, debug } => assert!(!debug.is_empty()),
        other => panic!("{other:?}"),
    }
    drop(events);
    assert_eq!(s.log.states(1), ["open", "half_closed_remote", "closed"]);
}

/// Review finding A1: a request body that was whole (END_STREAM had come) and still
/// buffered when the response ended was thrown away, and its end reported as a clean one.
#[tokio::test]
async fn a_body_buffered_when_the_response_ends_is_still_there_to_take() {
    let (mut c, mut s) = connected(8, &[]).await;
    // The whole request first, then the response.
    c.request(1, &POST, false).await;
    c.data(1, b"hello", true).await;
    let mut one = s.next().await;
    ok_head(&mut one.respond, true);
    assert_eq!(c.head(1).await.1, true);
    assert!(!one.body.is_end_stream(), "a body that has not been taken is not at its end");
    assert_eq!(&one.body.data().await.expect("the body ended without its bytes").unwrap()[..], b"hello");
    assert!(one.body.data().await.is_none());
    assert!(one.body.is_end_stream());

    // The response first, then the last of the request.
    c.request(3, &POST, false).await;
    let mut three = s.next().await;
    ok_head(&mut three.respond, true);
    assert_eq!(c.head(3).await.1, true);
    c.data(3, b"late", true).await;
    assert_eq!(&three.body.data().await.expect("the body ended without its bytes").unwrap()[..], b"late");
    assert!(three.body.data().await.is_none());
    assert!(three.body.is_end_stream());
    assert_eq!(s.log.states(3), ["open", "half_closed_local", "closed"]);

    // Bodies kept like that and never taken give their window back when they are let go of.
    let piece = noise(16_384);
    for stream in [5, 7, 9] {
        c.request(stream, &POST, false).await;
        let mut request = s.next().await;
        for n in 0..12 {
            c.data(stream, &piece, n == 11).await;
        }
        ok_head(&mut request.respond, true);
        assert_eq!(c.head(stream).await.1, true);
        drop(request);
    }
    // 589,824 bytes held and let go of, more than half the connection's window: it comes
    // back, with the nine bytes taken above.
    assert_eq!(c.expect().await, Frame::WindowUpdate { stream: 0, increment: 3 * 12 * 16_384 + 9 });
    // The connection is none the worse for any of it.
    c.send(Frame::Ping { ack: false, opaque: [1; 8] }).await;
    assert_eq!(c.expect().await, Frame::Ping { ack: true, opaque: [1; 8] });
}

/// Review finding A2: what a client had already sent after a request that was then refused
/// or rejected (its body, its trailers) ended the whole connection.
#[tokio::test]
async fn what_follows_a_refused_or_rejected_request_is_let_pass() {
    let (mut c, mut s) = connected(1, &[]).await;
    c.request(1, &POST, false).await;
    let mut one = s.next().await;
    // Over the cap: refused. Its body and trailers were on their way before the client knew.
    c.request(3, &POST, false).await;
    c.data(3, b"body", false).await;
    let fragment = c.block(&[("x-checksum", "abc")]);
    c.send(Frame::Headers { stream: 3, fragment, end_stream: true, end_headers: true, priority: None, padding: 0 }).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 3, code: code::REFUSED_STREAM });
    // The connection lives, and so does the stream that was open on it.
    c.send(Frame::Ping { ack: false, opaque: [3; 8] }).await;
    assert_eq!(c.expect().await, Frame::Ping { ack: true, opaque: [3; 8] });
    c.data(1, b"still here", true).await;
    assert_eq!(&one.body.data().await.unwrap().unwrap()[..], b"still here");
    ok_head(&mut one.respond, true);
    assert_eq!(c.head(1).await.1, true);

    // Not a request (no :path): rejected, and what follows it is let pass the same way.
    c.request(5, &[(":method", "POST"), (":scheme", "https")], false).await;
    c.data(5, b"body", false).await;
    let fragment = c.block(&[("x-checksum", "def")]);
    c.send(Frame::Headers { stream: 5, fragment, end_stream: true, end_headers: true, priority: None, padding: 0 }).await;
    assert_eq!(c.expect().await, Frame::RstStream { stream: 5, code: code::PROTOCOL_ERROR });
    c.send(Frame::Ping { ack: false, opaque: [5; 8] }).await;
    assert_eq!(c.expect().await, Frame::Ping { ack: true, opaque: [5; 8] });
    // The header table went on being kept through all of it: the next request reads right.
    c.request(7, &[(":method", "GET"), (":scheme", "https"), (":path", "/"), ("x-checksum", "def")], true).await;
    let seven = s.next().await;
    assert_eq!(pairs(&seven.headers).last(), Some(&("x-checksum", "def")));
    drop(c);
    assert_eq!(s.done.await.unwrap(), Vec::<String>::new());
}

/// Review finding A6: while the server side worked something out between two requests (the
/// identity a client's first request is sent on with), nothing on the connection moved: no
/// frame was read, answered or written.
#[tokio::test]
async fn the_connection_moves_while_something_is_worked_out_between_requests() {
    let (ours, theirs) = tokio::io::duplex(PIPE);
    let (tx, mut requests) = mpsc::unbounded_channel();
    let (worked_out, working) = tokio::sync::oneshot::channel::<&'static str>();
    let done = tokio::spawn(async move {
        let mut conn = Connection::handshake(theirs, 8, None).await.unwrap();
        let first = conn.accept().await.unwrap().unwrap();
        let found = conn.while_driving(async { working.await.unwrap() }).await;
        let _ = tx.send((first, found));
        let mut errors = Vec::new();
        while let Some(next) = conn.accept().await {
            match next {
                Ok(request) => {
                    let _ = tx.send((request, "after"));
                }
                Err(e) => errors.push(e.to_string()),
            }
        }
        errors
    });
    let mut c = client_on(ours);
    c.write(PREFACE).await;
    c.send(Frame::Settings { ack: false, values: vec![] }).await;
    assert!(matches!(c.expect().await, Frame::Settings { ack: false, .. }));
    assert!(matches!(c.expect().await, Frame::WindowUpdate { stream: 0, .. }));
    assert_eq!(c.expect().await, Frame::Settings { ack: true, values: vec![] });

    c.request(1, &GET, true).await;
    // The work is under way and stays so; the client is answered all the same.
    c.send(Frame::Ping { ack: false, opaque: [6; 8] }).await;
    assert_eq!(c.expect().await, Frame::Ping { ack: true, opaque: [6; 8] });
    // What it asks for meanwhile is kept, in its order, and a body is taken in.
    c.request(3, &POST, false).await;
    c.data(3, b"early", true).await;
    c.request(5, &GET, true).await;
    c.send(Frame::Ping { ack: false, opaque: [7; 8] }).await;
    assert_eq!(c.expect().await, Frame::Ping { ack: true, opaque: [7; 8] });
    assert!(requests.try_recv().is_err(), "a request was handed on before the work was done");

    worked_out.send("found").unwrap();
    let mut next = async || tokio::time::timeout(Duration::from_secs(5), requests.recv()).await.expect("no request in 5 s").unwrap();
    let (one, found) = next().await;
    assert_eq!((one.stream, found), (1, "found"));
    let (mut three, _) = next().await;
    assert_eq!(three.stream, 3);
    assert_eq!(&three.body.data().await.unwrap().unwrap()[..], b"early");
    assert_eq!(next().await.0.stream, 5);

    // A connection that ends while the work is under way does not end the work, and what
    // ended it is still reported, once, after the requests that had come.
    let (ours, theirs) = tokio::io::duplex(PIPE);
    let (worked_out, working) = tokio::sync::oneshot::channel::<()>();
    let done_two = tokio::spawn(async move {
        let mut conn = Connection::handshake(theirs, 8, None).await.unwrap();
        let first = conn.accept().await.unwrap().unwrap();
        conn.while_driving(async { working.await.unwrap() }).await;
        let mut rest = vec![format!("request {}", first.stream)];
        while let Some(next) = conn.accept().await {
            rest.push(match next {
                Ok(request) => format!("request {}", request.stream),
                Err(e) => e.to_string(),
            });
        }
        rest
    });
    let mut c2 = client_on(ours);
    c2.write(PREFACE).await;
    c2.send(Frame::Settings { ack: false, values: vec![] }).await;
    c2.request(1, &GET, true).await;
    c2.request(3, &GET, true).await;
    // A stream with an even id: the connection's end.
    c2.request(4, &GET, true).await;
    assert_eq!(c2.goaway().await.1, code::PROTOCOL_ERROR);
    worked_out.send(()).unwrap();
    let rest = done_two.await.unwrap();
    assert_eq!(rest.len(), 3, "{rest:?}");
    assert_eq!(rest[..2], ["request 1", "request 3"]);
    assert!(rest[2].contains("PROTOCOL_ERROR"), "{rest:?}");

    drop(c);
    assert_eq!(done.await.unwrap(), Vec::<String>::new());
}
