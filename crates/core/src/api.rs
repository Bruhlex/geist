//! The Data API: a local, read-only HTTP interface to recorded sessions, answering in JSON,
//! for scripts and agents. Modelled on powhttp's Data API.
//!
//! | Request | Answer |
//! |---|---|
//! | `GET /sessions` | every session served: `[{"id","name","entryIds"}]` |
//! | `GET /sessions/{s}` | one of them |
//! | `GET /sessions/{s}/entries` | its exchanges, without their bodies unless `?bodies=1`; `?selected`, `?bookmarked` and `?highlighted=red,strikethrough` narrow the list by the session's marks, as powhttp's do |
//! | `GET /sessions/{s}/entries/{e}` | one exchange, with its bodies unless `?bodies=0` |
//! | `GET /sessions/{s}/entries/{e}/websocket` | the WebSocket messages of an exchange, in order: fragments joined, permessage-deflate undone (`[]` for an exchange that was none) |
//! | `GET /connections/{conn}` | a connection's record as it is stored: who, where to, the whole ClientHello, the HTTP/2 opening, the identity shown to sites |
//! | `GET /tls/{conn}` | the events of a connection's TLS handshake, in order |
//! | `GET /http2/{conn}` | the stream ids of an HTTP/2 connection (`0` is the connection) |
//! | `GET /http2/{conn}/streams/{stream}` | that stream's frames and state changes, in order |
//!
//! An entry of an exchange a rule touched ([`crate::rules`]) also has `rules` (the rules'
//! ids), `sent` (the request head as it left, where it differs from `request`) and
//! `delivered` (the response head the client got, where it differs from `response`), as
//! `raw/NNNNNN.json` has them. Other entries have none of the three.
//!
//! `{s}` is a session directory's name or `active` (the session being recorded; for stored
//! sessions the last one given). `{e}` is an exchange's number or `active` (the newest).
//! The connection endpoints take `?session=`, `active` when absent.
//!
//! **What it serves is secret**: cookies, passwords and tokens in clear text. Whoever can
//! open the port on this machine can read them; nobody else must:
//!
//! - It binds a loopback address or does not start ([`check_loopback`]).
//! - `Host` must be `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`. A web page
//!   that had its own name resolve to this machine (DNS rebinding) sends its own name.
//! - A request with an `Origin` header is refused, whatever the origin, and so is one whose
//!   `Sec-Fetch-Site` is anything but `none`: both mean a web page made it. No answer ever
//!   carries a CORS header, and a preflight (`OPTIONS`) gets no permission.
//! - `GET` only. Nothing is ever written: the marks of a session ([`crate::marks`]) are
//!   read as they stand, and a `marks.json` that cannot be read is no marks and stays
//!   where it is.
//! - A path is made of ids, never of file names: a session id is compared with the names of
//!   the sessions the server was started with, entries, connections and streams are
//!   numbers. Nothing a client sends becomes part of a path.
//!
//! **A client of it cannot hold up the proxy.** The server has a thread and a runtime of
//! its own: reading a session's files, encoding a body and a client that reads slowly cost
//! the proxy's tasks nothing. It serves [`MAX_CONNECTIONS`] clients at once (further ones
//! wait unaccepted), gives a request head [`HEAD_TIMEOUT`] and [`http1::MAX_HEAD`] bytes,
//! reads no request body, and lets go of a client that takes nothing for [`WRITE_TIMEOUT`].
//! Every answer ends its connection.
//!
//! **Size.** No answer is built in memory: entries are written one by one as they are read
//! from the session, a body goes from its file through base64 into the answer in pieces of
//! [`BODY_PIECE`] bytes, and a connection's events are read line by line. So there is no
//! limit on a body's size and none is cut; an answer larger than [`FLUSH_AT`] bytes is sent
//! chunked. A session's index is read whole for a request that lists the session's entries
//! or asks for the newest (it has two short lines per exchange); one entry asked for by its
//! number is read from its own file, so a script that fetches every entry in turn does not
//! go through the index once per entry. There is no cache: every request reads the files
//! as they are at that moment.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufRead, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};

use crate::http1::{self, HeadError, Header, RequestHead};
use crate::marks::{self, Mark, Marks};
use crate::session::{IndexEntry, Session, SessionReader};

/// The port `run --api` and `api` use when none is given.
pub const DEFAULT_PORT: u16 = 7777;
/// How long a client may take to send its request head.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client may take nothing of an answer before it is let go of.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// How many clients are served at once. Further ones wait in the listen queue.
pub const MAX_CONNECTIONS: usize = 16;
/// How much of an answer is collected before it is sent on. An answer that never gets this
/// large is sent whole, with its length.
pub const FLUSH_AT: usize = 64 * 1024;
/// How much of a body is read and encoded at a time. A multiple of three: every piece but
/// the last encodes without padding.
pub const BODY_PIECE: usize = 48 * 1024;

/// What a client of the API may take of its time and attention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub head_timeout: Duration,
    pub write_timeout: Duration,
    pub max_connections: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options { head_timeout: HEAD_TIMEOUT, write_timeout: WRITE_TIMEOUT, max_connections: MAX_CONNECTIONS }
    }
}

/// Refuses an address that is not a loopback one: the API has no authentication and what
/// it serves must not leave the machine.
pub fn check_loopback(addr: SocketAddr) -> io::Result<()> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("the Data API serves cookies and passwords in clear text and listens on a loopback address only (127.0.0.1 or ::1), not on {addr}"),
    ))
}

/// The API's port, bound and not yet served.
pub struct Bound {
    listener: std::net::TcpListener,
    addr: SocketAddr,
}

/// Binds the API's port. The address must be a loopback one.
pub fn bind(addr: SocketAddr) -> io::Result<Bound> {
    check_loopback(addr)?;
    let listener = std::net::TcpListener::bind(addr).map_err(|e| io::Error::new(e.kind(), format!("cannot listen on {addr} for the Data API: {e}")))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    Ok(Bound { listener, addr })
}

/// Serves these session directories on `addr`: [`bind`], then [`Bound::serve`].
pub fn serve(addr: SocketAddr, sessions: Vec<PathBuf>, options: Options) -> io::Result<ApiServer> {
    bind(addr)?.serve(sessions, options)
}

/// One session the server was started with. Its id is its directory's name.
struct Served {
    id: String,
    dir: PathBuf,
}

struct State {
    port: u16,
    /// In the order given; the last is `active`.
    sessions: Vec<Served>,
    options: Options,
}

impl Bound {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Starts serving `sessions` (each a session directory; it may still be being
    /// recorded) on a thread of its own. The last one is `active`. Two directories of one
    /// name cannot be served together: the name is the id.
    pub fn serve(self, sessions: Vec<PathBuf>, options: Options) -> io::Result<ApiServer> {
        let invalid = |text: String| io::Error::new(io::ErrorKind::InvalidInput, text);
        if sessions.is_empty() {
            return Err(invalid("no session to serve".to_string()));
        }
        let mut served: Vec<Served> = Vec::new();
        for dir in sessions {
            Session::open(&dir)?;
            let dir = dir.canonicalize()?;
            let id = match dir.file_name().and_then(|name| name.to_str()) {
                Some(name) => name.to_string(),
                None => return Err(invalid(format!("{} has no name that can be a session id", dir.display()))),
            };
            if let Some(other) = served.iter().find(|s| s.id == id) {
                if other.dir == dir {
                    continue;
                }
                return Err(invalid(format!("two sessions named {id:?} ({} and {}): the name is the id", other.dir.display(), dir.display())));
            }
            served.push(Served { id, dir });
        }
        let state = Arc::new(State { port: self.addr.port(), sessions: served, options });
        // A runtime of its own on a thread of its own: nothing the API does is done on the
        // proxy's threads.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (stop, stopped) = oneshot::channel::<()>();
        let (done, is_done) = oneshot::channel::<()>();
        let listener = self.listener;
        std::thread::Builder::new().name("geist-api".to_string()).spawn(move || {
            runtime.block_on(accept(listener, state, stopped));
            // Ends every connection that is still being served.
            drop(runtime);
            let _ = done.send(());
        })?;
        Ok(ApiServer { addr: self.addr, stop: Some(stop), done: Some(is_done) })
    }
}

/// A Data API that is serving. Dropping it ends it; [`ApiServer::stop`] also waits until
/// its port is closed.
pub struct ApiServer {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    done: Option<oneshot::Receiver<()>>,
}

impl ApiServer {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Closes the port and ends every connection, and returns when that is done.
    pub async fn stop(mut self) {
        drop(self.stop.take());
        if let Some(done) = self.done.take() {
            let _ = done.await;
        }
    }
}

async fn accept(listener: std::net::TcpListener, state: Arc<State>, mut stopped: oneshot::Receiver<()>) {
    let Ok(listener) = TcpListener::from_std(listener) else { return };
    let places = Arc::new(Semaphore::new(state.options.max_connections.max(1)));
    loop {
        // A place first: beyond the cap a client waits in the listen queue.
        let place = tokio::select! {
            _ = &mut stopped => return,
            place = places.clone().acquire_owned() => match place {
                Ok(place) => place,
                Err(_) => return,
            },
        };
        let accepted = tokio::select! {
            _ = &mut stopped => return,
            accepted = listener.accept() => accepted,
        };
        let (tcp, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        // The listener is on loopback, so the peer is; were it ever not, it gets nothing.
        if !peer.ip().is_loopback() {
            continue;
        }
        let state = state.clone();
        tokio::spawn(async move {
            let _place = place;
            connection(tcp, &state).await;
        });
    }
}

/// An answer that is not the data asked for.
struct Refusal {
    status: u16,
    error: String,
}

enum Fail {
    Refused(Refusal),
    /// The session could not be read, or the client could not be written to.
    Io(io::Error),
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Fail {
        Fail::Io(e)
    }
}

fn refuse<T>(status: u16, error: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Refused(Refusal { status, error: error.into() }))
}

fn not_found<T>(what: impl Into<String>) -> Result<T, Fail> {
    refuse(404, what)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    }
}

/// The head of every answer but its framing. Never a CORS header: a page of another origin
/// is to learn nothing. `nosniff` and the resource policy keep a browser from handing the
/// JSON to a page that asked for it as a script or an image.
fn head_start(status: u16) -> String {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nCache-Control: no-store\r\nConnection: close\r\n",
        reason(status)
    );
    if status == 405 {
        head.push_str("Allow: GET\r\n");
    }
    head
}

/// An answer on its way out. What is put into it is collected up to [`FLUSH_AT`] bytes
/// and then sent on; until that first happens the answer can still become a refusal.
struct Out<'a> {
    io: &'a mut OwnedWriteHalf,
    buf: Vec<u8>,
    /// The `200` head has been sent: there is no way back.
    started: bool,
    /// The client speaks HTTP/1.1: a long answer is sent chunked. To an HTTP/1.0 client it
    /// ends with the connection.
    chunked: bool,
    /// The request was `HEAD`: no body, whatever the answer.
    head_only: bool,
    write_timeout: Duration,
}

impl Out<'_> {
    async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match tokio::time::timeout(self.write_timeout, self.io.write_all(bytes)).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "the client does not read")),
        }
    }

    async fn put(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= FLUSH_AT {
            self.flush().await?;
        }
        Ok(())
    }

    async fn json(&mut self, value: &impl serde::Serialize) -> io::Result<()> {
        let text = serde_json::to_vec(value).map_err(crate::session::json_error)?;
        self.put(&text).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        let mut wire = Vec::with_capacity(self.buf.len() + 512);
        if !self.started {
            self.started = true;
            wire.extend_from_slice(head_start(200).as_bytes());
            wire.extend_from_slice(if self.chunked { b"Transfer-Encoding: chunked\r\n\r\n" } else { b"\r\n" });
        }
        if !self.buf.is_empty() {
            if self.chunked {
                wire.extend_from_slice(format!("{:x}\r\n", self.buf.len()).as_bytes());
            }
            wire.extend_from_slice(&self.buf);
            if self.chunked {
                wire.extend_from_slice(b"\r\n");
            }
            self.buf.clear();
        }
        self.write(&wire).await
    }

    /// The end of an answer that went well.
    async fn finish(&mut self) -> io::Result<()> {
        if !self.started {
            let body = std::mem::take(&mut self.buf);
            return self.whole(200, &body).await;
        }
        self.flush().await?;
        if self.chunked {
            self.write(b"0\r\n\r\n").await?;
        }
        Ok(())
    }

    /// An answer sent whole, with its length.
    async fn whole(&mut self, status: u16, body: &[u8]) -> io::Result<()> {
        self.started = true;
        let mut wire = head_start(status).into_bytes();
        wire.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        if !self.head_only {
            wire.extend_from_slice(body);
        }
        self.write(&wire).await
    }
}

async fn connection(tcp: TcpStream, state: &State) {
    let _ = tcp.set_nodelay(true);
    let (read, mut write) = tcp.into_split();
    let mut reader = BufReader::new(read);
    let head = match tokio::time::timeout(state.options.head_timeout, http1::read_request_head(&mut reader)).await {
        Ok(Ok(head)) => Ok(head),
        // Nobody is there to be told.
        Ok(Err(HeadError::Closed)) => return,
        Ok(Err(HeadError::TooLarge)) => refuse(431, HeadError::TooLarge.to_string()),
        Ok(Err(e @ HeadError::Malformed(_))) => refuse(400, e.to_string()),
        Err(_) => refuse(408, "no complete request head in time"),
    };
    let mut out = Out {
        io: &mut write,
        buf: Vec::new(),
        started: false,
        chunked: head.as_ref().is_ok_and(|head| head.version >= 1),
        head_only: head.as_ref().is_ok_and(|head| head.method == "HEAD"),
        write_timeout: state.options.write_timeout,
    };
    let answered = match head {
        Ok(head) => answer(&head, state, &mut out).await,
        Err(fail) => Err(fail),
    };
    let sent = match answered {
        Ok(()) => out.finish().await,
        // Part of the answer is out: it cannot become another one. The connection is
        // dropped, and the client sees an answer that does not end.
        Err(_) if out.started => return,
        Err(Fail::Refused(refusal)) => {
            let body = json!({"error": refusal.error}).to_string();
            out.whole(refusal.status, body.as_bytes()).await
        }
        Err(Fail::Io(e)) => {
            let body = json!({"error": format!("the session cannot be read: {e}")}).to_string();
            out.whole(500, body.as_bytes()).await
        }
    };
    if sent.is_err() {
        return;
    }
    // The answer is out; what the client still sends (a body nobody asked for) is taken for
    // a moment, so that closing does not reset the connection under the answer.
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let _ = write.shutdown().await;
        let mut sink = [0u8; 4096];
        let mut left = 2 * http1::MAX_HEAD;
        while left > 0 {
            match reader.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
    })
    .await;
}

/// Whether the request is one a program on this machine made on purpose, and not one a web
/// page had a browser make.
fn check_caller(head: &RequestHead, port: u16) -> Result<(), Fail> {
    let named = |name: &'static str| head.headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(name));
    let hosts: Vec<&Header> = named("host").collect();
    let host = match hosts.as_slice() {
        [one] => std::str::from_utf8(&one.value).ok(),
        _ => None,
    };
    let own = [format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")];
    if !host.is_some_and(|host| own.iter().any(|name| name.eq_ignore_ascii_case(host))) {
        return refuse(403, format!("the Host header must be 127.0.0.1:{port}, localhost:{port} or [::1]:{port}"));
    }
    if named("origin").next().is_some() {
        return refuse(403, "a request with an Origin header comes from a web page; the Data API answers none");
    }
    if named("sec-fetch-site").any(|h| h.value != b"none") {
        return refuse(403, "a request whose Sec-Fetch-Site is not `none` comes from a web page; the Data API answers none");
    }
    Ok(())
}

/// `%41` → `A`. `None` for an escape that is not one and for what is not UTF-8.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok().filter(|_| hex.bytes().all(|b| b.is_ascii_hexdigit()))?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// An id that is a number: digits only, with or without leading zeros.
fn number(text: &str) -> Option<u64> {
    (!text.is_empty() && text.len() <= 19 && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse().ok())?
}

/// The value of a query parameter, when it is there.
fn param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode(key).as_deref() == Some(name)).then(|| percent_decode(value).unwrap_or_else(|| value.to_string()))
    })
}

/// What `?selected`, `?bookmarked` and `?highlighted` ask of an entry's marks. Each narrows
/// the list, and together they narrow it further.
#[derive(Debug, Default, PartialEq)]
struct MarkFilter {
    /// `?selected`, by presence: whatever its value.
    selected: bool,
    /// `?bookmarked`, by presence.
    bookmarked: bool,
    /// `?highlighted`: `None` when absent. A list of colours and/or `strikethrough`,
    /// separated by commas: an entry that has one of the colours, or is struck when
    /// `strikethrough` is among them. Empty: an entry with any colour.
    highlighted: Option<Vec<String>>,
}

/// What stands for a strikethrough in `?highlighted`, beside the colours.
const STRIKETHROUGH: &str = "strikethrough";

impl MarkFilter {
    fn of(query: &str) -> Result<MarkFilter, Fail> {
        let highlighted = match param(query, "highlighted") {
            None => None,
            Some(list) if list.is_empty() => Some(Vec::new()),
            Some(list) => {
                let asked: Vec<String> = list.split(',').map(str::to_string).collect();
                if let Some(unknown) = asked.iter().find(|one| *one != STRIKETHROUGH && !marks::COLOURS.contains(&one.as_str())) {
                    return refuse(400, format!("highlighted={list:?}: {unknown:?} is neither {STRIKETHROUGH} nor a colour ({})", marks::COLOURS.join(", ")));
                }
                Some(asked)
            }
        };
        Ok(MarkFilter { selected: param(query, "selected").is_some(), bookmarked: param(query, "bookmarked").is_some(), highlighted })
    }

    fn is_none(&self) -> bool {
        *self == MarkFilter::default()
    }

    fn admits(&self, marks: &Marks, seq: u64) -> bool {
        let mark = marks.entries.get(&seq);
        let highlighted = |asked: &Vec<String>| match mark {
            None => false,
            Some(mark) if asked.is_empty() => mark.highlight.is_some(),
            Some(mark) => asked.iter().any(|one| if one == STRIKETHROUGH { mark.strike } else { mark.highlight.as_deref() == Some(one.as_str()) }),
        };
        (!self.selected || marks.selection.contains(&seq)) && (!self.bookmarked || mark.is_some_and(|mark| mark.bookmark)) && self.highlighted.as_ref().is_none_or(highlighted)
    }
}

/// The marks of a session as they are now. Marks that cannot be read are no marks.
fn marks_of(dir: &Path) -> Marks {
    marks::read(dir).unwrap_or_default()
}

/// `?bodies`, `?bodies=1`, `?bodies=0`.
fn bodies_asked(query: &str, default: bool) -> Result<bool, Fail> {
    match param(query, "bodies").as_deref() {
        None => Ok(default),
        Some("" | "1" | "true") => Ok(true),
        Some("0" | "false") => Ok(false),
        Some(other) => refuse(400, format!("bodies={other:?}: 1 or 0")),
    }
}

impl State {
    /// The session an id names. The id is only ever compared.
    fn session(&self, id: &str) -> Result<&Served, Fail> {
        let found = if id == "active" { self.sessions.last() } else { self.sessions.iter().find(|s| s.id == id) };
        match found {
            Some(served) => Ok(served),
            None => not_found(format!("no session {id:?}")),
        }
    }
}

async fn answer(head: &RequestHead, state: &State, out: &mut Out<'_>) -> Result<(), Fail> {
    check_caller(head, state.port)?;
    if head.method != "GET" {
        return refuse(405, format!("{} is not answered: the Data API is read-only, GET only", head.method));
    }
    if !head.target.starts_with('/') {
        return refuse(400, "the request target must be a path");
    }
    let (path, query) = head.target.split_once('?').unwrap_or((&head.target, ""));
    let unknown = || not_found::<()>(format!("nothing at {path:?}"));
    let Some(segments) = path[1..].split('/').map(percent_decode).collect::<Option<Vec<String>>>() else {
        return unknown();
    };
    let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
    match segments.as_slice() {
        ["sessions"] => {
            out.put(b"[").await?;
            for (i, served) in state.sessions.iter().enumerate() {
                if i > 0 {
                    out.put(b",").await?;
                }
                out.json(&session_json(served)?).await?;
            }
            out.put(b"]").await?;
        }
        ["sessions", session] => out.json(&session_json(state.session(session)?)?).await?,
        ["sessions", session, "entries"] => {
            let served = state.session(session)?;
            let filter = MarkFilter::of(query)?;
            let bodies = bodies_asked(query, false)?;
            let reader = Session::open(&served.dir)?;
            let marks = marks_of(&served.dir);
            let mut conns = HashMap::new();
            out.put(b"[").await?;
            let mut first = true;
            for entry in exchanges(&reader)?.iter().filter(|entry| filter.is_none() || filter.admits(&marks, entry.seq)) {
                if !std::mem::take(&mut first) {
                    out.put(b",").await?;
                }
                write_entry(out, &reader, entry.seq, recorded(&reader, entry), bodies, &mut conns, marks.entries.get(&entry.seq)).await?;
            }
            out.put(b"]").await?;
        }
        ["sessions", session, "entries", entry] => {
            let served = state.session(session)?;
            let bodies = bodies_asked(query, true)?;
            let reader = Session::open(&served.dir)?;
            let marks = marks_of(&served.dir);
            // An exchange asked for by its number is in a file of that number: the index,
            // which grows with the session, is only gone through when that file does not
            // say enough (it is missing: a tunnel, nothing at all; or it is damaged).
            if let Some(seq) = number(entry)
                && let Ok(raw) = read_raw(&reader, seq)
            {
                return write_entry(out, &reader, seq, raw, bodies, &mut HashMap::new(), marks.entries.get(&seq)).await;
            }
            let all = reader.entries()?;
            let found = match *entry {
                "active" => all.iter().rfind(|e| e.kind == "http"),
                id => number(id).and_then(|seq| all.iter().find(|e| e.seq == seq)),
            };
            match found {
                Some(found) if found.kind == "http" => write_entry(out, &reader, found.seq, recorded(&reader, found), bodies, &mut HashMap::new(), marks.entries.get(&found.seq)).await?,
                Some(found) => {
                    return not_found(format!(
                        "{:06} in session {:?} is a {}, not an exchange: it has no request and no response (its line is in the session's index.jsonl)",
                        found.seq, served.id, found.kind
                    ));
                }
                None => return not_found(format!("no entry {entry:?} in session {:?}", served.id)),
            }
        }
        ["sessions", session, "entries", entry, "websocket"] => {
            let served = state.session(session)?;
            let reader = Session::open(&served.dir)?;
            let seq = match *entry {
                "active" => reader.entries()?.iter().rfind(|e| e.kind == "http").map(|e| e.seq),
                // As for the entry itself: its own file says that it is there, the index
                // is gone through only when that file does not.
                id => number(id).filter(|seq| read_raw(&reader, *seq).is_ok() || reader.entries().is_ok_and(|all| all.iter().any(|e| e.seq == *seq && e.kind == "http"))),
            };
            let Some(seq) = seq else {
                return not_found(format!("no entry {entry:?} in session {:?}", served.id));
            };
            // powhttp answers 404 for an entry that is no WebSocket; here that is a list
            // without messages, which is what was asked for and is true.
            out.put(b"[").await?;
            for (i, message) in reader.ws_messages(seq, crate::ws::Keep::VIEW)?.iter().enumerate() {
                if i > 0 {
                    out.put(b",").await?;
                }
                out.json(&message_json(message)).await?;
            }
            out.put(b"]").await?;
        }
        ["connections", conn] => {
            // The record as it is stored, byte for byte: it is rewritten whole each time
            // (never half a file), and is JSON already.
            let (_, _, record) = connection_of(state, query, conn)?;
            out.put(record.as_bytes()).await?;
        }
        ["tls", conn] => {
            let (reader, conn, _) = connection_of(state, query, conn)?;
            out.put(b"[").await?;
            write_events(out, &reader, conn, "tls", None).await?;
            out.put(b"]").await?;
        }
        ["http2", conn] => {
            let (reader, conn, _) = connection_of(state, query, conn)?;
            let mut streams = BTreeSet::new();
            for_each_event(&reader, conn, |event| {
                if event["kind"] == "h2" {
                    streams.insert(event["stream"].as_u64().unwrap_or(0));
                }
            })?;
            out.json(&streams).await?;
        }
        ["http2", conn, "streams", stream] => {
            let (reader, conn, _) = connection_of(state, query, conn)?;
            let Some(stream) = number(stream).filter(|id| *id <= u64::from(u32::MAX)) else {
                return not_found(format!("no stream {stream:?}: a stream id is a number"));
            };
            out.put(b"[").await?;
            // Stream 0 is the connection itself, which is there: one that had no HTTP/2
            // said nothing on it. Any other stream without an event never was.
            if write_events(out, &reader, conn, "h2", Some(stream)).await? == 0 && stream != 0 {
                return not_found(format!("no stream {stream} on connection {conn:06}"));
            }
            out.put(b"]").await?;
        }
        _ => return unknown(),
    }
    Ok(())
}

/// A WebSocket message in powhttp's shape (`side`, `startedAt`, `endedAt`, `content`), and
/// after it what powhttp does not tell: its number, its first frame's opcode, its size on
/// the wire, and whether what is given is cut or still compressed.
fn message_json(message: &crate::ws::Message) -> Value {
    let unix_ms = |text: &str| {
        time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok().map(|t| (t.unix_timestamp_nanos() / 1_000_000) as i64)
    };
    let data = || BASE64.encode(&message.data);
    // Text is given as text when that is what the bytes are: a text message that is cut
    // inside a character, or is still compressed, is its bytes.
    let text = (message.opcode == 1 && !message.compressed).then(|| std::str::from_utf8(&message.data).ok()).flatten();
    let content = match (message.opcode, text) {
        (1, Some(text)) => json!({"type": "text", "text": text}),
        (1 | 2, _) => json!({"type": "binary", "data": data()}),
        // A close frame without a code is, by the RFC, to be read as 1005.
        (8, _) => json!({
            "type": "close",
            "code": message.data.get(..2).map_or(1005, |code| u16::from_be_bytes([code[0], code[1]])),
            "reason": BASE64.encode(message.data.get(2..).unwrap_or_default()),
        }),
        (9, _) => json!({"type": "ping", "data": data()}),
        (10, _) => json!({"type": "pong", "data": data()}),
        _ => json!({"type": "unknown", "data": data()}),
    };
    json!({
        "index": message.index,
        "side": if message.from_client { "client" } else { "server" },
        "startedAt": unix_ms(&message.time),
        "endedAt": unix_ms(&message.end),
        "content": content,
        "opcode": crate::ws::opcode_name(message.opcode),
        "length": message.length,
        "truncated": message.truncated,
        "compressed": message.compressed,
    })
}

/// The exchanges of a session, in order. A tunnel is in the index and is no entry: it has
/// no request and no response.
fn exchanges(reader: &SessionReader) -> io::Result<Vec<IndexEntry>> {
    Ok(reader.entries()?.into_iter().filter(|entry| entry.kind == "http").collect())
}

fn entry_id(seq: u64) -> String {
    format!("{seq:06}")
}

fn session_json(served: &Served) -> io::Result<Value> {
    let reader = Session::open(&served.dir)?;
    let ids: Vec<String> = exchanges(&reader)?.iter().map(|entry| entry_id(entry.seq)).collect();
    Ok(json!({"id": served.id, "name": served.id, "entryIds": ids}))
}

/// The session `?session=` names (`active` when absent), the connection `id` names in it,
/// and that connection's record as it is stored.
fn connection_of(state: &State, query: &str, id: &str) -> Result<(SessionReader, u64, String), Fail> {
    let served = state.session(param(query, "session").as_deref().unwrap_or("active"))?;
    let reader = Session::open(&served.dir)?;
    let missing = || not_found(format!("no connection {id:?} in session {:?}", served.id));
    let Some(conn) = number(id) else { return missing() };
    match reader.connection_json(conn) {
        Ok(record) => Ok((reader, conn, record)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => missing(),
        Err(e) => Err(Fail::Io(e)),
    }
}

/// Calls `each` with every event of a connection, in order.
/// The log is read line by line: that of a long HTTP/2 connection is large. A connection
/// without events has no log; a last line cut short is left out.
fn for_each_event(reader: &SessionReader, conn: u64, mut each: impl FnMut(&Value)) -> io::Result<()> {
    let file = match File::open(reader.connection_events_path(conn)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut lines = io::BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        if lines.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        if let Ok(event) = serde_json::from_slice::<Value>(text) {
            each(&event);
        }
    }
}

/// Writes the events of one kind (and, for HTTP/2, of one stream; an event without a
/// stream is the connection's, stream 0) as the elements of a list, each as it stands in
/// the log. Returns how many there were.
async fn write_events(out: &mut Out<'_>, reader: &SessionReader, conn: u64, kind: &str, stream: Option<u64>) -> Result<usize, Fail> {
    // The log is read in pieces, so that what is written in between can wait for the
    // client: the matching lines of one piece are collected, then sent.
    let mut count = 0;
    let mut pending: Vec<u8> = Vec::new();
    let file = match File::open(reader.connection_events_path(conn)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(Fail::Io(e)),
    };
    let mut lines = io::BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        if lines.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        let Ok(event) = serde_json::from_slice::<Value>(text) else { continue };
        if event["kind"] != kind || stream.is_some_and(|id| event["stream"].as_u64().unwrap_or(0) != id) {
            continue;
        }
        if count > 0 {
            pending.push(b',');
        }
        count += 1;
        pending.extend_from_slice(text);
        if pending.len() >= FLUSH_AT {
            out.put(&pending).await?;
            pending.clear();
        }
    }
    out.put(&pending).await?;
    Ok(count)
}

/// What the index says of an exchange whose `raw/NNNNNN.json` cannot be read, in that
/// file's terms, so that the entry is there and says what is wrong with it.
fn from_index(entry: &IndexEntry, why: &str) -> Value {
    let index = &entry.json;
    json!({
        "start": index["t"],
        "client": index["client"],
        "method": index["method"],
        "url": index["url"],
        "proto": index["proto"],
        "upstream": index["upstream"],
        "req_headers": [],
        "res_headers": [],
        "status": index["status"],
        "outcome": "unknown",
        "error": format!("raw/{:06}.json cannot be read ({why}); this entry is what the index says", entry.seq),
        "notes": [],
        "conn": index["conn"],
        "stream": index["stream"],
    })
}

/// `raw/NNNNNN.json` of an exchange, when it is there and is an object; else why not.
fn read_raw(reader: &SessionReader, seq: u64) -> Result<Value, String> {
    let raw = reader.raw_json(seq).map_err(|e| e.to_string()).and_then(|text| serde_json::from_str::<Value>(&text).map_err(|e| e.to_string()))?;
    if raw.is_object() { Ok(raw) } else { Err("not an object".to_string()) }
}

/// What is recorded of an exchange the index lists: its `raw/NNNNNN.json`, or, when that
/// cannot be read, what the index says of it.
fn recorded(reader: &SessionReader, entry: &IndexEntry) -> Value {
    read_raw(reader, entry.seq).unwrap_or_else(|why| from_index(entry, &why))
}

/// `ip:port` as powhttp's socket address.
fn socket_address(text: Option<&str>) -> Value {
    match text.and_then(|text| text.parse::<SocketAddr>().ok()) {
        Some(addr) => json!({"ip": addr.ip().to_string(), "port": addr.port()}),
        None => Value::Null,
    }
}

/// The first value of a header in a recorded list (`[[name, value], …]`), when it is text.
fn recorded_header<'a>(headers: &'a Value, name: &str) -> Option<&'a str> {
    headers.as_array()?.iter().find(|h| h[0].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name)))?[1].as_str()
}

/// Path and query of the request: on HTTP/2 the `:path` the client sent, otherwise what
/// follows the authority in the URL. (A request the proxy refused before it had a URL, a
/// `CONNECT` to something that is no `host:port`, is recorded with its target: that is it.)
fn request_path(raw: &Value) -> Value {
    if let Some(path) = recorded_header(&raw["req_headers"], ":path") {
        return path.into();
    }
    let Some(url) = raw["url"].as_str() else { return Value::Null };
    match url.split_once("://") {
        Some((_, rest)) => match rest.find(['/', '?']) {
            Some(at) if rest[at..].starts_with('?') => format!("/{}", &rest[at..]).into(),
            Some(at) => rest[at..].into(),
            None => "/".into(),
        },
        None => url.into(),
    }
}

/// What an entry carries of its connection: the TLS facts (`null` for a connection without
/// a ClientHello, plain HTTP) and the client's process (`null` when it is not known). Both
/// `null` for a connection whose record cannot be read.
fn conn_facts(reader: &SessionReader, conn: u64) -> (Value, Value) {
    let Some(record) = reader.connection_json(conn).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok()) else {
        return (Value::Null, Value::Null);
    };
    // As it is recorded: powhttp's `pid` and `name`, and the program's `path`.
    let process = if record["process"].is_object() { record["process"].clone() } else { Value::Null };
    (tls_facts(&record, conn), process)
}

fn tls_facts(record: &Value, conn: u64) -> Value {
    let hello = &record["client_hello"];
    if !hello.is_object() {
        return Value::Null;
    }
    let pair = |first: (&str, &Value), second: (&str, &Value)| if first.1.is_null() && second.1.is_null() { Value::Null } else { json!({first.0: first.1, second.0: second.1}) };
    json!({
        "connectionId": entry_id(conn),
        "tlsVersion": record["server"]["version"],
        "cipherSuite": record["server"]["cipher_suite"],
        "ja3": pair(("string", &hello["ja3"]), ("hash", &hello["ja3_hash"])),
        "ja4": pair(("raw", &hello["ja4_r"]), ("hashed", &hello["ja4"])),
    })
}

fn size_of(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// Writes one exchange as an entry: `raw` is what is recorded of it ([`recorded`]). With
/// `bodies`, `request.body` and `response.body` are there: base64 of the bytes in
/// `raw/NNNNNN.req` / `.res`, streamed from the file, `null` when there were none. Without,
/// the two keys are absent; `bodySize` says what was left out. `mark` is what the session's
/// marks say of it, when they say anything.
async fn write_entry(
    out: &mut Out<'_>,
    reader: &SessionReader,
    seq: u64,
    raw: Value,
    bodies: bool,
    conns: &mut HashMap<u64, (Value, Value)>,
    mark: Option<&Mark>,
) -> Result<(), Fail> {
    let (request_body, response_body) = (reader.request_body_path(seq), reader.response_body_path(seq));
    let (request_size, response_size) = (size_of(&request_body), size_of(&response_body));
    let conn = raw["conn"].as_u64();
    let (tls, process) = match conn {
        Some(id) => conns.entry(id).or_insert_with(|| conn_facts(reader, id)).clone(),
        None => (Value::Null, Value::Null),
    };
    let http2 = match (conn, raw["stream"].as_u64()) {
        (Some(conn), Some(stream)) => json!({"connectionId": entry_id(conn), "streamId": stream}),
        _ => Value::Null,
    };
    // A response there is from the moment its head arrived. What the proxy answered by
    // itself (a 400, a 502) is not the site's and is not one.
    let has_response = !raw["headers_at"].is_null();
    let response = if has_response {
        json!({
            "httpVersion": raw["proto"],
            "statusCode": raw["status"],
            // The reason phrase is not recorded.
            "statusText": null,
            "headers": raw["res_headers"],
            "bodySize": response_size,
        })
    } else {
        Value::Null
    };
    let is_websocket = has_response && raw["status"] == 101 && recorded_header(&raw["req_headers"], "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let started_at = raw["start"]
        .as_str()
        .and_then(|text| time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok())
        .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as i64);
    let timings = &raw["timings"];
    let mut fields = json!({
        "id": entry_id(seq),
        "url": raw["url"],
        "clientAddr": socket_address(raw["client"].as_str()),
        // Where the request went, once the site has answered: not known before, not in a
        // session from before it was recorded, and not through an upstream proxy.
        "remoteAddr": socket_address(raw["remote_addr"].as_str()),
        "httpVersion": raw["proto"],
        "transactionType": "request",
        "isPush": false,
        "request": {
            "method": raw["method"],
            "path": request_path(&raw),
            "httpVersion": raw["proto"],
            "headers": raw["req_headers"],
            "bodySize": request_size,
        },
        "response": response,
        "isWebSocket": is_websocket,
        "tls": tls,
        "http2": http2,
        "connectionId": conn.map(entry_id),
        "timings": {
            "startedAt": started_at,
            "blocked": timings["blocked"],
            "dns": timings["dns"],
            "connect": timings["connect"],
            "ssl": timings["tls"],
            "send": timings["send"],
            "wait": timings["wait"],
            "receive": timings["receive"],
        },
        // The program the client is, where the proxy could tell (see `process`).
        "process": process,
        "outcome": raw["outcome"],
        "error": raw["error"],
        "identity": raw["identity"],
        "notes": raw["notes"],
        "upstream": raw["upstream"],
        // The session's marks (`marks.json`), which powhttp only filters by.
        "bookmarked": mark.is_some_and(|mark| mark.bookmark),
        "highlight": mark.and_then(|mark| mark.highlight.as_deref()),
        "struck": mark.is_some_and(|mark| mark.strike),
    });
    // What the rules did, when they did something: the ids of the rules, the request head
    // as it left and the response head as it was delivered, as `raw/NNNNNN.json` has them.
    for key in ["rules", "sent", "delivered"] {
        if let (Some(value), Some(fields)) = (raw.get(key).filter(|value| !value.is_null()), fields.as_object_mut()) {
            fields.insert(key.to_string(), value.clone());
        }
    }

    out.put(b"{").await?;
    for (i, (key, value)) in fields.as_object().into_iter().flatten().enumerate() {
        if i > 0 {
            out.put(b",").await?;
        }
        out.json(key).await?;
        out.put(b":").await?;
        let body = match key.as_str() {
            "request" => Some((&request_body, request_size)),
            "response" if value.is_object() => Some((&response_body, response_size)),
            _ => None,
        };
        match body {
            Some((path, size)) if bodies => {
                // The object as it is, and the body as its last member.
                let object = serde_json::to_vec(value).map_err(crate::session::json_error)?;
                out.put(&object[..object.len() - 1]).await?;
                out.put(b",\"body\":").await?;
                if size == 0 {
                    out.put(b"null").await?;
                } else {
                    out.put(b"\"").await?;
                    write_base64(out, path, size).await?;
                    out.put(b"\"").await?;
                }
                out.put(b"}").await?;
            }
            _ => out.json(value).await?,
        }
    }
    out.put(b"}").await?;
    Ok(())
}

/// The first `size` bytes of a file as base64, piece by piece. (A body still arriving
/// grows; what is sent is what `bodySize` said.)
async fn write_base64(out: &mut Out<'_>, path: &Path, size: u64) -> Result<(), Fail> {
    let mut file = File::open(path)?.take(size);
    let mut piece = vec![0u8; BODY_PIECE];
    let mut text = String::with_capacity(BODY_PIECE / 3 * 4 + 4);
    loop {
        // A whole piece, or the end: only the last piece may be padded.
        let mut filled = 0;
        while filled < piece.len() {
            match file.read(&mut piece[filled..])? {
                0 => break,
                n => filled += n,
            }
        }
        if filled == 0 {
            return Ok(());
        }
        text.clear();
        BASE64.encode_string(&piece[..filled], &mut text);
        out.put(text.as_bytes()).await?;
        if filled < piece.len() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_digits_and_an_escape_is_two_hex_digits() {
        assert_eq!((number("000012"), number("7"), number("0")), (Some(12), Some(7), Some(0)));
        for not in ["", "+1", "-1", "1e3", " 1", "1 ", "0x10", "１", "99999999999999999999", "1/..", "../1"] {
            assert_eq!(number(not), None, "{not:?}");
        }
        assert_eq!(percent_decode("a%2Fb%2e%2E").as_deref(), Some("a/b.."));
        assert_eq!(percent_decode("plain").as_deref(), Some("plain"));
        for not in ["%", "%2", "%zz", "%+1", "%ff"] {
            assert_eq!(percent_decode(not), None, "{not:?}");
        }
    }

    #[test]
    fn query_parameters_are_found_by_name() {
        assert_eq!(param("session=a%20b&bodies=1", "session").as_deref(), Some("a b"));
        assert_eq!(param("bodies", "bodies").as_deref(), Some(""));
        assert_eq!(param("xbodies=1", "bodies"), None);
        assert_eq!(param("", "bodies"), None);
        assert!(matches!(bodies_asked("bodies=1", false), Ok(true)));
        assert!(matches!(bodies_asked("bodies=0", true), Ok(false)));
        assert!(matches!(bodies_asked("other=1", true), Ok(true)));
        assert!(matches!(bodies_asked("bodies=maybe", true), Err(Fail::Refused(Refusal { status: 400, .. }))));
    }

    #[test]
    fn mark_filters_are_read_by_presence_and_narrow_each_other() {
        let of = |query: &str| MarkFilter::of(query).unwrap_or_else(|_| panic!("{query} was refused"));
        assert!(of("").is_none() && of("bodies=1").is_none() && of("xselected&bookmarkedx=1").is_none());
        assert_eq!(of("selected"), MarkFilter { selected: true, ..MarkFilter::default() });
        assert_eq!(of("bookmarked=0&selected=false"), MarkFilter { selected: true, bookmarked: true, highlighted: None });
        assert_eq!(of("highlighted").highlighted, Some(vec![]));
        assert_eq!(of("highlighted=red%2Cstrikethrough").highlighted, Some(vec!["red".to_string(), "strikethrough".to_string()]));
        for not in ["highlighted=teal", "highlighted=red,", "highlighted=,", "highlighted=red%20", "highlighted=STRIKETHROUGH"] {
            assert!(matches!(MarkFilter::of(not), Err(Fail::Refused(Refusal { status: 400, .. }))), "{not}");
        }

        let mut marks = Marks::default();
        marks.entries.insert(1, Mark { bookmark: true, highlight: Some("red".into()), strike: false });
        marks.entries.insert(2, Mark { strike: true, ..Mark::default() });
        marks.selection = vec![2, 3];
        let admitted = |query: &str| (1..=3u64).filter(|seq| of(query).admits(&marks, *seq)).collect::<Vec<_>>();
        assert_eq!(admitted(""), [1, 2, 3]);
        assert_eq!(admitted("selected"), [2, 3]);
        assert_eq!(admitted("bookmarked"), [1]);
        assert_eq!(admitted("highlighted"), [1]);
        assert_eq!(admitted("highlighted=strikethrough"), [2]);
        assert_eq!(admitted("highlighted=blue,strikethrough,red"), [1, 2]);
        assert_eq!(admitted("selected&highlighted=strikethrough"), [2]);
        assert_eq!(admitted("selected&bookmarked"), Vec::<u64>::new());
    }

    #[test]
    fn the_path_of_a_request_is_what_follows_the_authority() {
        let path = |raw: Value| request_path(&raw);
        assert_eq!(path(json!({"url": "http://a.test/x/y?z=1", "req_headers": [["Host", "a.test"]]})), "/x/y?z=1");
        assert_eq!(path(json!({"url": "https://a.test", "req_headers": []})), "/");
        assert_eq!(path(json!({"url": "https://a.test?q=1", "req_headers": []})), "/?q=1");
        assert_eq!(path(json!({"url": "a.test:443", "req_headers": []})), "a.test:443");
        // HTTP/2: what the client sent, not what the URL was put together as.
        assert_eq!(path(json!({"url": "https://a.test/x", "req_headers": [[":method", "GET"], [":path", "/x?"]]})), "/x?");
        assert_eq!(path(json!({"req_headers": []})), Value::Null);
    }

    #[test]
    fn only_loopback_addresses_pass() {
        for ok in ["127.0.0.1:7777", "127.8.9.10:1", "[::1]:7777"] {
            assert!(check_loopback(ok.parse().unwrap()).is_ok(), "{ok}");
        }
        for not in ["0.0.0.0:7777", "[::]:7777", "192.168.1.5:7777", "10.0.0.1:1", "[fe80::1]:7777", "169.254.1.1:7777", "[::ffff:127.0.0.1]:7777"] {
            assert!(check_loopback(not.parse().unwrap()).is_err(), "{not}");
        }
    }
}
