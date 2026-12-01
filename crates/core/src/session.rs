//! The session store: one directory, two layers.
//!
//! - `raw/` is lossless and is what the program itself reads: `raw/NNNNNN.json` (both heads
//!   as ordered lists in their original spelling, timings, outcome), the HTTP/1 request
//!   head byte for byte as it was received in `raw/NNNNNN.reqhead` (also when the proxy
//!   refused it), and the bodies as untouched bytes in `raw/NNNNNN.req` / `.res`, written
//!   as they pass.
//! - `index.jsonl` and `http/NNNNNN.txt` are the readable rendering: plain text, for a
//!   person or an agent to read with ordinary tools.
//!
//! An exchange's files are written before its index line, and the line in one `write`, so a
//! reader never sees a line without its files or half a line. Everything holds cookies and
//! credentials in clear text: directories are 0700, files 0600.
//!
//! An exchange reaches the disk when it begins, not when it ends: `raw/NNNNNN.json` is
//! written with the request head and the outcome `in flight`, and the index gets a line of
//! kind `begin`. The json is written again when the response head arrives and when the
//! exchange ends (always whole: to a temporary name, then renamed), and the bodies are
//! appended as they pass. A proxy that is killed therefore leaves, for an exchange it was
//! in the middle of, the request, the response head if it had one, and the bodies so far;
//! [`SessionReader`] presents such an exchange as `unfinished`.
//!
//! An exchange the proxy made itself ([`crate::replay`]) is recorded like one a client
//! sent ([`Session::begin_repeat`]): its `client` is `repeat` or `compose` instead of an
//! address, and a repeat has `repeat_of`, the number of the exchange it repeats, in
//! `raw/NNNNNN.json` and in both of its index lines.
//!
//! **What the rules changed** ([`crate::rules`]) is recorded beside what was there before,
//! never in its place: `method`, `url`, `req_headers`, `status` and `res_headers` of
//! `raw/NNNNNN.json` are always the client's request and the site's response. An exchange
//! a rule touched has `rules` (the rules' ids), and, where they differ, `sent` (the request
//! head as it left) and `delivered` (the response head the client got); its index line has
//! `rules` too, and `http/NNNNNN.txt` shows the changed version under its own heading.
//! A body a rule changed is kept whole beside the one that came: `raw/NNNNNN.req.sent.bin`
//! is the request body as it left, `raw/NNNNNN.res.delivered.bin` the response body as the
//! client got it (without any content coding: a body is changed decoded and sent on so);
//! `raw/NNNNNN.req` and `.res` are always the client's and the site's bytes. `sent` and
//! `delivered` are then there even when the two heads are the same.
//!
//! **A hold at a breakpoint** ([`crate::rules::hold`]) has two lines in the index, with the
//! number of the exchange that is held:
//! `{"kind":"breakpoint","seq":12,"id":7,"phase":"request","event":"hit"}` when it begins
//! and one with `resumed`, `edited`, `aborted` or `timeout` when it ends. They are not
//! entries ([`SessionReader::entries`] leaves them out, as it does `ws` lines).
//!
//! **Recording can be switched off and on** ([`Session::set_recording`]). Whether a thing
//! is recorded is decided once, when it begins: an exchange ([`Session::begin`]), a client
//! connection (`Session::connection`), a tunnel, an exchange's WebSocket frames. What
//! begins while recording is off gets no number and writes nothing, to its end, also when
//! recording is switched on again meanwhile; what had begun before is recorded to its end.
//! The index says when the switch was thrown: `{"kind":"recording","on":false}`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::broadcast;

use crate::http1::Header;
use crate::render::{self, BODY_PREFIX, Body, ExchangeView, ResponseView};

/// Index lines a slow subscriber may fall behind by before it is told it lagged.
const SUBSCRIBER_BACKLOG: usize = 4096;

pub(crate) type Clock = Box<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// A session being recorded.
pub struct Session {
    dir: PathBuf,
    next_seq: AtomicU64,
    written: AtomicU64,
    /// Guards every append to `index.jsonl`, and with it the order subscribers see.
    index: Mutex<File>,
    lines: broadcast::Sender<String>,
    clock: Clock,
    /// Set once a write to the session has failed and stderr was told.
    pub(crate) complained: AtomicBool,
    /// The number the next client connection gets (`raw/conn/NNNNNN.json`).
    pub(crate) next_conn: AtomicU64,
    /// Whether what begins now is recorded. See [`Session::set_recording`].
    recording: AtomicBool,
    /// The hosts of https exchanges whose responses offered HTTP/3 (`Alt-Svc: h3=…`): what a
    /// launched browser is offered to speak HTTP/3 with ([`crate::browser`]).
    h3_hosts: Mutex<std::collections::BTreeSet<String>>,
    /// The mirror every file written here is handed to, once there is one
    /// ([`crate::replica`]). Nothing waits for it.
    replica: std::sync::OnceLock<Arc<crate::replica::Replica>>,
}

/// What is known about an exchange when it starts.
#[derive(Debug, Clone)]
pub struct ExchangeMeta {
    /// The peer, `ip:port`.
    pub client: String,
    pub host: String,
    pub method: String,
    pub url: String,
    /// `HTTP/1.1`, `HTTP/2.0`.
    pub proto: String,
    /// Which upstream identity the request got, e.g. `profile:chrome_149`.
    pub upstream: String,
    /// The request head as the client sent it: order and spelling.
    pub req_headers: Vec<Header>,
    /// True when the order is not the client's (the stage 1 HTTP/2 server).
    pub req_headers_normalised: bool,
    /// HTTP/1: the request head's bytes exactly as received (for a head the proxy refused:
    /// what was read of it). Kept as `raw/NNNNNN.reqhead`. `None` for HTTP/2, where no
    /// such bytes exist in this stage.
    pub req_head_raw: Option<Vec<u8>>,
    /// The client connection the request came on (`raw/conn/NNNNNN.json`).
    pub conn: Option<u64>,
    /// HTTP/2 and HTTP/3: the stream of that connection (a QUIC stream id is 62 bits).
    pub stream: Option<u64>,
}

/// How an exchange ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Complete,
    /// It stopped part-way: the client went away, the proxy was stopped.
    Incomplete,
    Failed(String),
}

/// A connection that was passed through without being read.
#[derive(Debug, Clone)]
pub struct TunnelRecord {
    pub client: String,
    pub host: String,
    /// `passthrough`, `not tls`, …
    pub reason: String,
    /// The upstream proxy the connection went through, `scheme://host:port`, if any.
    pub via: Option<String>,
    /// The connection's record (`raw/conn/NNNNNN.json`): what the client sent first.
    pub conn: Option<u64>,
    /// Bytes from the client to the site.
    pub up_bytes: u64,
    /// Bytes from the site to the client.
    pub down_bytes: u64,
    /// How long it was open. Its start is taken as this long before now.
    pub ms: u64,
}

/// `raw/NNNNNN.json`: everything about an exchange but its bodies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawExchange {
    pub seq: u64,
    pub start: String,
    pub headers_at: Option<String>,
    /// `None` while the exchange is in flight (and for good when the proxy died first).
    pub end: Option<String>,
    pub client: String,
    pub host: String,
    pub method: String,
    pub url: String,
    pub proto: String,
    pub upstream: String,
    #[serde(with = "header_list")]
    pub req_headers: Vec<Header>,
    pub req_headers_normalised: bool,
    /// `raw/NNNNNN.reqhead` when the request head's bytes were kept (HTTP/1): `req_headers`
    /// has the names and values, that file the spacing, the line ends and the request line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_head: Option<String>,
    /// `0` when no response head arrived.
    pub status: u16,
    #[serde(with = "header_list")]
    pub res_headers: Vec<Header>,
    /// Always true in this stage: the upstream client hands headers over in its own types.
    pub res_headers_normalised: bool,
    /// Fields the client sent after its body. Absent from the file when there were none.
    #[serde(with = "header_list", default, skip_serializing_if = "Vec::is_empty")]
    pub req_trailers: Vec<Header>,
    /// Fields the site sent after its body (gRPC's status is among these).
    #[serde(with = "header_list", default, skip_serializing_if = "Vec::is_empty")]
    pub res_trailers: Vec<Header>,
    pub req_bytes: u64,
    pub res_bytes: u64,
    /// `complete`, `incomplete` or `failed`; `in flight` in a file written before the
    /// exchange ended. The byte counts of such a file are those of the moment it was
    /// written: the bodies' own files say how much arrived.
    pub outcome: String,
    pub error: Option<String>,
    pub notes: Vec<String>,
    /// The client connection the request came on: `raw/conn/NNNNNN.json`, `tls/NNNNNN.txt`.
    /// Absent in sessions recorded before connections were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn: Option<u64>,
    /// HTTP/2 and HTTP/3: the stream of that connection the exchange was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<u64>,
    /// What the site was shown, once that is decided per connection: `mirrored`,
    /// `nearest:chrome_149`, `profile:chrome_149`, `plain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// `ip:port` of the site, as the connection the request went over reports it. Absent
    /// in sessions recorded before it was kept, while no response head has come, and for
    /// a request that went through an upstream proxy (which resolved the name itself).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
    /// For an exchange the proxy made itself by repeating another (`client` is then
    /// `repeat`): the number of the exchange that was repeated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_of: Option<u64>,
    /// The rules that touched the exchange, by id (`block#0`, `no_caching`), in the order
    /// they did. Absent when none did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// The request as it left for the site, when a rule made it differ from the client's
    /// (`method`, `url`, `req_headers` above are always the client's). When it was the
    /// body that was changed, that is in `raw/NNNNNN.req.sent.bin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent: Option<SentHead>,
    /// The response head as the client got it, when a rule made it differ from the site's
    /// (`status`, `res_headers` above are always the site's). When it was the body that was
    /// changed, that is in `raw/NNNNNN.res.delivered.bin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered: Option<DeliveredHead>,
    #[serde(default)]
    pub timings: Timings,
}

/// `sent` of [`RawExchange`]: the request head that left, where the rules changed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentHead {
    pub method: String,
    pub url: String,
    #[serde(with = "header_list")]
    pub headers: Vec<Header>,
}

/// `delivered` of [`RawExchange`]: the response head the client got, where the rules
/// changed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveredHead {
    pub status: u16,
    #[serde(with = "header_list")]
    pub headers: Vec<Header>,
}

/// How long each phase of an exchange took, in milliseconds. `None` (`null`) is "not
/// known", never "nothing": a phase the exchange did not reach, or one the upstream client
/// does not report.
///
/// - `blocked`: from the request head being read to the upstream client being called.
/// - `dns`, `connect`, `tls`: always `None` for now. The upstream client (`wreq` 0.16.1)
///   reports the addresses of the connection a response came over and nothing about how
///   long resolving, connecting or its handshake took, nor whether the connection was new.
///   Where one had to be made, that time is inside `send` and `wait`.
/// - `send`: from that call to the last byte of the request being handed over (at once for
///   a request without a body).
/// - `wait`: from there to the response head; from the call when the head came before the
///   request body was through.
/// - `receive`: from the response head to the end of the response body.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Timings {
    pub blocked: Option<f64>,
    pub dns: Option<f64>,
    pub connect: Option<f64>,
    pub tls: Option<f64>,
    pub send: Option<f64>,
    pub wait: Option<f64>,
    pub receive: Option<f64>,
}

impl Timings {
    /// Whether no phase is known.
    pub fn is_empty(&self) -> bool {
        *self == Timings::default()
    }
}

/// Headers in JSON: `[[name, value], …]`, a value that is not UTF-8 as `{"base64": "…"}`.
mod header_list {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum Value {
        Text(String),
        Bytes { base64: String },
    }

    pub fn serialize<S: Serializer>(headers: &[Header], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(headers.iter().map(|h| {
            let value = match std::str::from_utf8(&h.value) {
                Ok(text) => Value::Text(text.to_string()),
                Err(_) => Value::Bytes { base64: BASE64.encode(&h.value) },
            };
            (&h.name, value)
        }))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Header>, D::Error> {
        let pairs = Vec::<(String, Value)>::deserialize(d)?;
        pairs
            .into_iter()
            .map(|(name, value)| {
                let value = match value {
                    Value::Text(text) => text.into_bytes(),
                    Value::Bytes { base64 } => BASE64.decode(base64).map_err(serde::de::Error::custom)?,
                };
                Ok(Header { name, value })
            })
            .collect()
    }
}

#[derive(Serialize)]
struct HttpLine<'a> {
    seq: u64,
    t: String,
    kind: &'a str,
    client: &'a str,
    host: &'a str,
    role: &'a str,
    method: &'a str,
    url: &'a str,
    status: u16,
    ms: u64,
    req_bytes: u64,
    res_bytes: u64,
    proto: &'a str,
    upstream: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    conn: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repeat_of: Option<u64>,
    file: String,
    raw: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    err: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    incomplete: bool,
    /// The rules that touched the exchange. Absent when none did.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    rules: &'a [String],
}

/// The index line written when an exchange begins. The line written when it ends
/// (`kind` `http`) has the same `seq` and supersedes it.
#[derive(Serialize)]
struct BeginLine<'a> {
    seq: u64,
    t: String,
    kind: &'a str,
    client: &'a str,
    host: &'a str,
    method: &'a str,
    url: &'a str,
    proto: &'a str,
    upstream: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    conn: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repeat_of: Option<u64>,
    raw: String,
}

/// The outcome of an exchange that has not ended, in `raw/NNNNNN.json`.
pub const IN_FLIGHT: &str = "in flight";

#[derive(Serialize)]
struct TunnelLine<'a> {
    seq: u64,
    t: String,
    kind: &'a str,
    client: &'a str,
    host: &'a str,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    conn: Option<u64>,
    up_bytes: u64,
    down_bytes: u64,
    ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    via: Option<&'a str>,
}

pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

static LOCAL_OFFSET: std::sync::OnceLock<UtcOffset> = std::sync::OnceLock::new();

/// Asks the system for the local time zone offset and keeps the answer for the life of the
/// process. The `time` crate only answers while the process has a single thread, so a
/// program calls this first thing in `main`; asked later, from inside a runtime, the answer
/// is UTC.
pub fn remember_local_offset() -> UtcOffset {
    *LOCAL_OFFSET.get_or_init(|| UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC))
}

pub(crate) fn local_offset() -> UtcOffset {
    LOCAL_OFFSET.get().copied().unwrap_or_else(|| UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC))
}

/// Where sessions go unless told otherwise: `$GEIST_SESSIONS` when set, else
/// `<cache dir>/geist/sessions`.
pub fn default_sessions_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("GEIST_SESSIONS").filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let cache = if cfg!(target_os = "macos") {
        home.join("Library").join("Caches")
    } else {
        match std::env::var_os("XDG_CACHE_HOME") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => home.join(".cache"),
        }
    };
    cache.join("geist").join("sessions")
}

/// A directory for a session started now by this process:
/// `<sessions dir>/<YYYY-MM-DDTHH-MM-SS>-<pid>`, in local time.
pub fn new_session_dir() -> PathBuf {
    let now = OffsetDateTime::now_utc().to_offset(local_offset());
    let stamp = format!(
        "{:04}-{:02}-{:02}T{:02}-{:02}-{:02}-{}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        std::process::id()
    );
    default_sessions_dir().join(stamp)
}

/// The session in the default sessions directory that was started last, if there is one.
pub fn latest_session_dir() -> Option<PathBuf> {
    let started = |dir: &PathBuf| {
        let index = fs::metadata(dir.join("index.jsonl")).ok()?;
        index.created().or_else(|_| index.modified()).ok()
    };
    fs::read_dir(default_sessions_dir())
        .ok()?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter_map(|dir| Some((started(&dir)?, dir)))
        .max()
        .map(|(_, dir)| dir)
}

pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)
}

pub(crate) fn json_error(e: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl Session {
    /// Starts a session in `dir`, creating it with `raw/` and `http/` (all 0700). A directory
    /// that already holds a session is refused: its files would be written over. So is one
    /// that holds anything else. An empty directory that exists is used as it is: its
    /// permissions are not changed (what is made inside is private all the same).
    pub fn create(dir: &Path) -> io::Result<Arc<Session>> {
        // Asked once: a session reads in one time zone from start to end.
        let offset = local_offset();
        Session::create_with_clock(dir, Box::new(move || OffsetDateTime::now_utc().to_offset(offset)))
    }

    pub(crate) fn create_with_clock(dir: &Path, clock: Clock) -> io::Result<Arc<Session>> {
        // A directory that is already there is somebody's: it is used only when it is
        // empty, and its permissions are theirs to set. One that holds a session is told
        // apart so that the message can say what is wrong.
        match fs::read_dir(dir) {
            Ok(mut entries) => {
                if dir.join("index.jsonl").exists() {
                    return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{} already holds a session", dir.display())));
                }
                if entries.next().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::DirectoryNotEmpty,
                        format!("{} is not empty and not a session: a session needs a directory of its own", dir.display()),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => private_dir(dir)?,
            Err(e) => return Err(io::Error::new(e.kind(), format!("session directory {}: {e}", dir.display()))),
        }
        private_dir(&dir.join("raw"))?;
        private_dir(&dir.join("http"))?;
        private_dir(&dir.join(crate::connstore::CONN_DIR))?;
        private_dir(&dir.join(crate::connstore::TEXT_DIR))?;
        let index = OpenOptions::new().append(true).create_new(true).mode(0o600).open(dir.join("index.jsonl"))?;
        let (lines, _) = broadcast::channel(SUBSCRIBER_BACKLOG);
        Ok(Arc::new(Session {
            dir: dir.to_path_buf(),
            next_seq: AtomicU64::new(1),
            written: AtomicU64::new(0),
            index: Mutex::new(index),
            lines,
            clock,
            complained: AtomicBool::new(false),
            next_conn: AtomicU64::new(1),
            recording: AtomicBool::new(true),
            h3_hosts: Mutex::new(std::collections::BTreeSet::new()),
            replica: std::sync::OnceLock::new(),
        }))
    }

    /// Opens a session directory for reading. It may still be being recorded.
    pub fn open(dir: &Path) -> io::Result<SessionReader> {
        if !dir.join("index.jsonl").is_file() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} is not a session: no index.jsonl", dir.display())));
        }
        Ok(SessionReader { dir: dir.to_path_buf() })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// From now on every file written into the session is handed to `replica` as well.
    pub(crate) fn mirror_into(&self, replica: Arc<crate::replica::Replica>) {
        let _ = self.replica.set(replica);
    }

    /// The file `name` (relative to the session directory) has just been written: the
    /// mirror, when there is one, is told. It takes the name and returns at once.
    pub(crate) fn wrote(&self, name: &str) {
        if let Some(replica) = self.replica.get() {
            replica.changed(name);
        }
    }

    /// Switches recording off or on. While it is off the proxy forwards as ever and what
    /// begins is not recorded: no exchange, no tunnel, no connection, and no number is used
    /// up. What is in flight at the switch is recorded to its end. A switch that changes
    /// something puts one line in the index, `{"kind":"recording","on":…}`.
    pub fn set_recording(&self, on: bool) {
        // Under the index's lock: two switches at once leave their lines in the order in
        // which they took effect.
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        if self.recording.swap(on, Ordering::SeqCst) == on {
            return;
        }
        let text = format!("{{\"kind\":\"recording\",\"on\":{on}}}");
        match index.write_all(format!("{text}\n").as_bytes()) {
            Ok(()) => {
                self.wrote("index.jsonl");
                let _ = self.lines.send(text);
            }
            Err(e) => {
                drop(index);
                self.complain(&format!("index.jsonl: {e}"));
            }
        }
    }

    /// Whether what begins now is recorded.
    pub fn recording(&self) -> bool {
        self.recording.load(Ordering::SeqCst)
    }

    /// Starts recording an exchange. Its number is given now, and what is known of it goes
    /// to disk now: `raw/NNNNNN.json` (outcome `in flight`) and a `begin` line in the
    /// index. The line of kind `http` is written when it finishes, so those are in order
    /// of completion.
    ///
    /// A session that cannot be written does not make this fail: the writer keeps the
    /// failure and the exchange is marked with it (see [`ExchangeWriter::finish`]).
    ///
    /// While recording is off the writer that comes back records nothing
    /// ([`ExchangeWriter::recorded`] is false): it has no number, and nothing said to it
    /// reaches the disk.
    pub fn begin(self: &Arc<Self>, meta: ExchangeMeta) -> io::Result<ExchangeWriter> {
        self.begin_repeat(meta, None)
    }

    /// [`Session::begin`] for an exchange the proxy makes itself (`meta.client` is then
    /// `repeat` or `compose`, not a peer). `repeat_of` is the number of the exchange a
    /// repeat repeats: it is in the record and in both of the exchange's index lines.
    pub fn begin_repeat(self: &Arc<Self>, meta: ExchangeMeta, repeat_of: Option<u64>) -> io::Result<ExchangeWriter> {
        let recorded = self.recording();
        let mut writer = ExchangeWriter {
            // A number is taken only by what is recorded.
            seq: if recorded { self.next_seq.fetch_add(1, Ordering::Relaxed) } else { 0 },
            recorded,
            start: (self.clock)(),
            session: self.clone(),
            meta,
            repeat_of,
            headers_at: None,
            status: 0,
            res_headers: Vec::new(),
            req_trailers: Vec::new(),
            res_trailers: Vec::new(),
            notes: Vec::new(),
            req: BodyFile::default(),
            res: BodyFile::default(),
            finished: false,
            recording_failed: None,
            identity: None,
            remote_addr: None,
            rules: Vec::new(),
            sent_head: None,
            delivered_head: None,
            sent_body: None,
            delivered_body: None,
            holding: None,
            timings_given: None,
            began: Instant::now(),
            called: None,
            sent: None,
            head: None,
            done: None,
        };
        if !recorded {
            return Ok(writer);
        }
        let raw_name = writer.name("raw", "json");
        if let Some(head) = &writer.meta.req_head_raw {
            let name = writer.name("raw", "reqhead");
            let written = private_file(&self.dir.join(&name)).and_then(|mut f| f.write_all(head));
            if written.is_ok() {
                self.wrote(&name);
            }
            let _ = writer.keep_failure(&name, written);
        }
        let written = writer.write_in_flight().and_then(|()| {
            self.append(
                &BeginLine {
                    seq: writer.seq,
                    t: render::index_time(writer.start),
                    kind: "begin",
                    client: &writer.meta.client,
                    host: &writer.meta.host,
                    method: &writer.meta.method,
                    url: &writer.meta.url,
                    proto: &writer.meta.proto,
                    upstream: &writer.meta.upstream,
                    conn: writer.meta.conn,
                    stream: writer.meta.stream,
                    repeat_of: writer.repeat_of,
                    raw: raw_name.clone(),
                },
                false,
            )
        });
        let _ = writer.keep_failure(&raw_name, written);
        Ok(writer)
    }

    /// Records a connection that was passed through unread: one index line, no files.
    /// Whether a tunnel is recorded is decided when it begins, as for everything else, and
    /// this is called when it ends: the caller asks [`Session::recording`] at the beginning
    /// and does not call this for a tunnel that began while it was off.
    pub fn tunnel(&self, t: TunnelRecord) -> io::Result<()> {
        let start = (self.clock)() - time::Duration::milliseconds(i64::try_from(t.ms).unwrap_or(i64::MAX));
        self.append(
            &TunnelLine {
            seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
            t: render::index_time(start),
            kind: "tunnel",
            client: &t.client,
            host: &t.host,
            reason: &t.reason,
            conn: t.conn,
            up_bytes: t.up_bytes,
            down_bytes: t.down_bytes,
            ms: t.ms,
            via: t.via.as_deref(),
            },
            true,
        )
    }

    /// The hosts of https exchanges whose responses offered HTTP/3, in order.
    pub fn h3_hosts(&self) -> Vec<String> {
        self.h3_hosts.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
    }

    /// A response head of an exchange for `url`: its host is kept when it offers HTTP/3
    /// (`Alt-Svc`), an https URL's only (QUIC is for https), at most
    /// [`crate::browser::MAX_HOSTS`] of them.
    fn saw_response(&self, url: &str, headers: &[Header]) {
        let offered = || headers.iter().any(|h| h.name.eq_ignore_ascii_case("alt-svc") && crate::browser::offers_h3(&h.value));
        if !url.get(..8).is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://")) || !offered() {
            return;
        }
        let Some(host) = crate::browser::valid_host(&crate::listener::host_of(url)) else { return };
        let mut hosts = self.h3_hosts.lock().unwrap_or_else(|e| e.into_inner());
        if hosts.len() < crate::browser::MAX_HOSTS {
            hosts.insert(host);
        }
    }

    /// The time, as this session tells it.
    pub(crate) fn now(&self) -> OffsetDateTime {
        (self.clock)()
    }

    /// Every index line from now on, as written, without its line break. A receiver that
    /// falls more than a few thousand lines behind gets `RecvError::Lagged`.
    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.lines.subscribe()
    }

    /// How many exchanges have finished and tunnels have ended (`begin` lines are not counted).
    pub fn count(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// Says on stderr, once per session, that the session could not be written. Every
    /// exchange it happens to carries the failure itself; this is for whoever watches the
    /// terminal and would otherwise learn of a full disk when reading the session.
    pub(crate) fn complain(&self, what: &str) {
        if !self.complained.swap(true, Ordering::SeqCst) {
            eprintln!(
                "geist: recording failed: {what}. Traffic is still forwarded, but {} is missing data from here on; \
                 each exchange it happens to says so (\"recording failed\"). This is reported once.",
                self.dir.display()
            );
        }
    }

    /// Appends one line to the index in a single write, then tells the subscribers.
    /// `counted` is false for a `begin` line.
    pub(crate) fn append(&self, line: &impl Serialize, counted: bool) -> io::Result<()> {
        // serde_json escapes neither `&` nor `<`: URLs are meant to be grepped as they are.
        let mut text = serde_json::to_string(line).map_err(json_error)?;
        text.push('\n');
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = index.write_all(text.as_bytes()) {
            self.complain(&format!("index.jsonl: {e}"));
            return Err(e);
        }
        if counted {
            self.written.fetch_add(1, Ordering::Relaxed);
        }
        self.wrote("index.jsonl");
        text.pop();
        // No subscribers is not an error.
        let _ = self.lines.send(text);
        Ok(())
    }
}

/// A body on its way to `raw/`: the file is made when the first byte arrives.
#[derive(Default)]
struct BodyFile {
    file: Option<File>,
    /// Bytes that are in the file.
    bytes: u64,
    /// A write failed: the file is a prefix of the body and stays one.
    broken: bool,
}

impl BodyFile {
    fn write(&mut self, path: &Path, chunk: &[u8]) -> io::Result<()> {
        // After a failure nothing more is written: a file with a hole in it would pass for
        // the body, a prefix does not.
        if chunk.is_empty() || self.broken {
            return Ok(());
        }
        let written = (|| {
            let file = match &mut self.file {
                Some(file) => file,
                none => none.insert(private_file(path)?),
            };
            file.write_all(chunk)
        })();
        match written {
            Ok(()) => self.bytes += chunk.len() as u64,
            Err(_) => self.broken = true,
        }
        written
    }

    /// Closes the file and reads back as much of it as the readable layer may show.
    fn close(&mut self, path: &Path) -> Vec<u8> {
        let mut prefix = Vec::new();
        if self.file.take().is_some() {
            // What cannot be read back is simply not shown; the raw file is the record.
            let _ = File::open(path).and_then(|f| f.take(BODY_PREFIX as u64).read_to_end(&mut prefix));
        }
        prefix
    }
}

/// Records one exchange as it happens. Dropping it without [`finish`](Self::finish) records
/// it as incomplete.
pub struct ExchangeWriter {
    session: Arc<Session>,
    /// `0` for a writer that records nothing.
    seq: u64,
    /// False when the exchange began while recording was off: nothing of it is written.
    recorded: bool,
    meta: ExchangeMeta,
    /// See [`Session::begin_repeat`].
    repeat_of: Option<u64>,
    start: OffsetDateTime,
    headers_at: Option<OffsetDateTime>,
    status: u16,
    res_headers: Vec<Header>,
    req_trailers: Vec<Header>,
    res_trailers: Vec<Header>,
    notes: Vec<String>,
    req: BodyFile,
    res: BodyFile,
    finished: bool,
    /// The first write of this exchange that failed, if one did.
    recording_failed: Option<String>,
    identity: Option<String>,
    remote_addr: Option<std::net::SocketAddr>,
    /// What the rules did: see [`RawExchange::rules`], `sent`, `delivered`.
    rules: Vec<String>,
    sent_head: Option<SentHead>,
    delivered_head: Option<DeliveredHead>,
    /// The sizes of the changed bodies on disk (`.req.sent.bin`, `.res.delivered.bin`).
    sent_body: Option<u64>,
    delivered_body: Option<u64>,
    /// What the record says when the exchange ends while a breakpoint holds it.
    holding: Option<String>,
    /// Timings given whole (an exchange read in from a HAR): in place of those measured.
    timings_given: Option<Timings>,
    // For the timings: when the request head had been read, the upstream client was
    // called, the request was handed over in full, the response head came, the response
    // body ended. Each as far as the exchange got.
    began: Instant,
    called: Option<Instant>,
    sent: Option<Instant>,
    head: Option<Instant>,
    done: Option<Instant>,
}

impl ExchangeWriter {
    /// The exchange's number; `0` when it is not recorded.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Whether this exchange is recorded: false for one that began while recording was off.
    pub fn recorded(&self) -> bool {
        self.recorded
    }

    fn name(&self, dir: &str, ext: &str) -> String {
        format!("{dir}/{:06}.{ext}", self.seq)
    }

    /// A piece of the request body, appended to `raw/NNNNNN.req` as it passes.
    ///
    /// A failure is returned and also kept: the exchange will be written out as one whose
    /// recording failed, so the caller may go on forwarding and need not remember.
    pub fn request_body(&mut self, chunk: &[u8]) -> io::Result<()> {
        if !self.recorded {
            return Ok(());
        }
        let name = self.name("raw", "req");
        let written = self.req.write(&self.session.dir.join(&name), chunk);
        if written.is_ok() {
            self.session.wrote(&name);
        }
        self.keep_failure(&name, written)
    }

    /// Remembers the first failed write of this exchange and has stderr told.
    fn keep_failure(&mut self, file: &str, written: io::Result<()>) -> io::Result<()> {
        if let Err(e) = &written {
            let what = format!("{file}: {e}");
            self.session.complain(&what);
            self.recording_failed.get_or_insert(what);
        }
        written
    }

    /// The response head, as the upstream client returned it. It goes to disk now.
    pub fn response_head(&mut self, status: u16, headers: Vec<Header>) {
        self.session.saw_response(&self.meta.url, &headers);
        self.head.get_or_insert_with(Instant::now);
        self.headers_at = Some((self.session.clock)());
        self.status = status;
        self.res_headers = headers;
        let written = self.write_in_flight();
        let _ = self.keep_failure(&self.name("raw", "json"), written);
    }

    /// The request is about to be given to the upstream client: `blocked` ends here.
    pub fn upstream_called(&mut self) {
        self.called.get_or_insert_with(Instant::now);
    }

    /// The last byte of the request has been handed to the upstream client (for a request
    /// without a body: right after the call).
    pub fn request_sent(&mut self) {
        self.sent.get_or_insert_with(Instant::now);
    }

    /// The response body has been received to its end.
    pub fn response_done(&mut self) {
        self.done.get_or_insert_with(Instant::now);
    }

    /// The HTTP version the exchange turned out to be spoken in, where that was not known
    /// when it began: a request the proxy makes itself without being told a version leaves
    /// the choice to the site. What was written when it began said the version expected.
    pub fn proto(&mut self, proto: &str) {
        self.meta.proto = proto.to_string();
    }

    /// What the site was shown for this exchange: `mirrored`, `nearest:chrome_149`,
    /// `profile:chrome_149`, `plain`.
    pub fn identity(&mut self, identity: &str) {
        self.identity = Some(identity.to_string());
    }

    /// The address of the site the request went to. Said before [`Self::response_head`],
    /// it is in what that writes to disk.
    pub fn remote_addr(&mut self, addr: std::net::SocketAddr) {
        self.remote_addr = Some(addr);
    }

    /// Rules that touched this exchange, by id: each is named once, in the order given.
    pub fn rules(&mut self, applied: &[String]) {
        for id in applied {
            if !self.rules.contains(id) {
                self.rules.push(id.clone());
            }
        }
    }

    /// The request head as it leaves for the site, where a rule made it differ from the
    /// client's. Said before the upstream client is called.
    pub fn sent(&mut self, method: &str, url: &str, headers: Vec<Header>) {
        self.sent_head = Some(SentHead { method: method.to_string(), url: url.to_string(), headers });
    }

    /// The response head as the client gets it, where a rule made it differ from the
    /// site's. Said before [`Self::response_head`], it is in what that writes to disk.
    pub fn delivered(&mut self, status: u16, headers: Vec<Header>) {
        self.delivered_head = Some(DeliveredHead { status, headers });
    }

    /// The request body as it leaves for the site, where a rule changed it: written whole
    /// to `raw/NNNNNN.req.sent.bin` (the client's is in `raw/NNNNNN.req`, as always).
    pub fn sent_body(&mut self, body: &[u8]) {
        self.sent_body = self.changed_body("req.sent.bin", body);
    }

    /// The response body as the client gets it, where a rule changed it: written whole to
    /// `raw/NNNNNN.res.delivered.bin` (the site's is in `raw/NNNNNN.res`, as always).
    pub fn delivered_body(&mut self, body: &[u8]) {
        self.delivered_body = self.changed_body("res.delivered.bin", body);
    }

    fn changed_body(&mut self, ext: &str, body: &[u8]) -> Option<u64> {
        if !self.recorded {
            return None;
        }
        let name = self.name("raw", ext);
        let written = private_file(&self.session.dir.join(&name)).and_then(|mut f| f.write_all(body));
        if written.is_ok() {
            self.session.wrote(&name);
        }
        self.keep_failure(&name, written).ok().map(|()| body.len() as u64)
    }

    /// Says that a breakpoint holds the exchange from now on (`Some`), or no longer
    /// (`None`). An exchange that is written out while it is held — the proxy was stopped
    /// — has the text among its notes.
    pub fn holding(&mut self, note: Option<String>) {
        self.holding = note;
    }

    /// The timings of an exchange that was not measured here (one read in from a HAR file,
    /// [`crate::har`]): what the record says in place of what this writer measured.
    pub(crate) fn set_timings(&mut self, timings: Timings) {
        self.timings_given = Some(timings);
    }

    /// The phases as far as they were reached. See [`Timings`].
    fn timings(&self) -> Timings {
        if let Some(given) = self.timings_given {
            return given;
        }
        let ms = |from: Instant, to: Instant| Some(to.saturating_duration_since(from).as_secs_f64() * 1000.0);
        let Some(called) = self.called else { return Timings::default() };
        // A head that came before the request was through was not waited for from there.
        let waited_from = self.sent.filter(|sent| self.head.is_none_or(|head| *sent <= head)).unwrap_or(called);
        Timings {
            blocked: ms(self.began, called),
            dns: None,
            connect: None,
            tls: None,
            send: self.sent.and_then(|sent| ms(called, sent)),
            wait: self.head.and_then(|head| ms(waited_from, head)),
            receive: self.head.zip(self.done).and_then(|(head, done)| ms(head, done)),
        }
    }

    /// Everything about the exchange but its bodies, as it stands now.
    fn snapshot(&self, outcome: &str, end: Option<OffsetDateTime>, error: Option<String>) -> RawExchange {
        RawExchange {
            seq: self.seq,
            start: render::index_time(self.start),
            headers_at: self.headers_at.map(render::index_time),
            end: end.map(render::index_time),
            client: self.meta.client.clone(),
            host: self.meta.host.clone(),
            method: self.meta.method.clone(),
            url: self.meta.url.clone(),
            proto: self.meta.proto.clone(),
            upstream: self.meta.upstream.clone(),
            req_headers: self.meta.req_headers.clone(),
            req_headers_normalised: self.meta.req_headers_normalised,
            req_head: self.meta.req_head_raw.as_ref().map(|_| self.name("raw", "reqhead")),
            status: self.status,
            res_headers: self.res_headers.clone(),
            res_headers_normalised: true,
            req_trailers: self.req_trailers.clone(),
            res_trailers: self.res_trailers.clone(),
            req_bytes: self.req.bytes,
            res_bytes: self.res.bytes,
            outcome: outcome.to_string(),
            error,
            notes: self.notes.iter().chain(&self.holding).cloned().collect(),
            conn: self.meta.conn,
            stream: self.meta.stream,
            identity: self.identity.clone(),
            remote_addr: self.remote_addr.map(|addr| addr.to_string()),
            repeat_of: self.repeat_of,
            rules: self.rules.clone(),
            sent: self.sent_head.clone(),
            delivered: self.delivered_head.clone(),
            timings: self.timings(),
        }
    }

    /// `raw/NNNNNN.json`, whole or not at all: a reader (or a kill) never meets half of it.
    fn write_json(&self, raw: &RawExchange) -> io::Result<()> {
        if !self.recorded {
            return Ok(());
        }
        let mut json = serde_json::to_vec_pretty(raw).map_err(json_error)?;
        json.push(b'\n');
        let name = self.name("raw", "json");
        let path = self.session.dir.join(&name);
        let tmp = self.session.dir.join(self.name("raw", "json.tmp"));
        private_file(&tmp).and_then(|mut f| f.write_all(&json))?;
        fs::rename(&tmp, &path)?;
        self.session.wrote(&name);
        Ok(())
    }

    /// Puts what is known so far on disk, for the case that the proxy does not live to see
    /// the end of the exchange.
    fn write_in_flight(&self) -> io::Result<()> {
        let mut raw = self.snapshot(IN_FLIGHT, None, None);
        raw.notes.push(format!(
            "in flight: this file was written {}; the byte counts and notes are those of that moment, and what passed of the \
             bodies since is in raw/{:06}.req and raw/{:06}.res",
            if self.headers_at.is_some() { "when the response head arrived" } else { "when the exchange began" },
            self.seq,
            self.seq
        ));
        self.write_json(&raw)
    }

    /// A file of this exchange that is written elsewhere (its WebSocket frames) could not
    /// be written: the exchange is recorded as one whose recording failed.
    pub(crate) fn recording_failed(&mut self, what: &str) {
        self.recording_failed.get_or_insert_with(|| what.to_string());
    }

    /// A piece of the response body, appended to `raw/NNNNNN.res` as it passes.
    pub fn response_body(&mut self, chunk: &[u8]) -> io::Result<()> {
        if !self.recorded {
            return Ok(());
        }
        let name = self.name("raw", "res");
        let written = self.res.write(&self.session.dir.join(&name), chunk);
        if written.is_ok() {
            self.session.wrote(&name);
        }
        self.keep_failure(&name, written)
    }

    /// The fields the client sent after its request body.
    pub fn request_trailers(&mut self, trailers: Vec<Header>) {
        self.req_trailers = trailers;
    }

    /// The fields the site sent after its response body.
    pub fn response_trailers(&mut self, trailers: Vec<Header>) {
        self.res_trailers = trailers;
    }

    /// Something the reader must know to not misread the record, e.g. that the head sent
    /// upstream differs from the client's.
    pub fn note(&mut self, text: &str) {
        self.notes.push(text.to_string());
    }

    /// Writes the exchange out: `raw/NNNNNN.json`, `http/NNNNNN.txt`, then its index line.
    ///
    /// When any write of this exchange failed (now or while its bodies passed), the index
    /// line is written all the same, with `err` starting `recording failed:`; an exchange
    /// that was otherwise complete is then `failed`. The error is returned too.
    pub fn finish(mut self, outcome: Outcome) -> io::Result<()> {
        self.finished = true;
        self.write_out(outcome)
    }

    fn write_out(&mut self, outcome: Outcome) -> io::Result<()> {
        if !self.recorded {
            return Ok(());
        }
        let end = (self.session.clock)();
        let dir = &self.session.dir;
        let (req_name, res_name) = (self.name("raw", "req"), self.name("raw", "res"));
        let (raw_name, txt_name) = (self.name("raw", "json"), self.name("http", "txt"));
        let req_prefix = self.req.close(&dir.join(&req_name));
        let res_prefix = self.res.close(&dir.join(&res_name));
        let (mut outcome, mut error) = match outcome {
            Outcome::Complete => ("complete", None),
            Outcome::Incomplete => ("incomplete", None),
            Outcome::Failed(error) => ("failed", Some(error)),
        };
        let incomplete = outcome == "incomplete";
        let mut recording_failed = self.recording_failed.take();
        // What happened to the exchange comes first, what happened to its record after.
        let with_failure = |error: &Option<String>, failure: &str| match error {
            Some(error) if !error.contains("recording failed: ") => Some(format!("{error}; recording failed: {failure}")),
            Some(error) => Some(error.clone()),
            None => Some(format!("recording failed: {failure}")),
        };
        if let Some(failure) = &recording_failed {
            error = with_failure(&error, failure);
            if outcome == "complete" {
                outcome = "failed";
            }
        }

        let mut raw = self.snapshot(outcome, Some(end), error);
        // A file that cannot be written does not cost the exchange its index line: the
        // line is what `show` lists, and it then says what is missing.
        let mut late_failure = |file: &str, written: io::Result<()>, raw: &mut RawExchange| {
            if let Err(e) = written {
                let what = format!("{file}: {e}");
                self.session.complain(&what);
                raw.error = with_failure(&raw.error, &what);
                if raw.outcome == "complete" {
                    raw.outcome = "failed".to_string();
                }
                recording_failed.get_or_insert(what);
            }
        };
        let written = self.write_json(&raw);
        late_failure(&raw_name, written, &mut raw);

        let (sent_name, delivered_name) = (self.name("raw", "req.sent.bin"), self.name("raw", "res.delivered.bin"));
        let (sent_prefix, delivered_prefix) = (body_prefix(&dir.join(&sent_name)), body_prefix(&dir.join(&delivered_name)));
        let changed = render::Changed {
            rules: &raw.rules,
            sent: raw.sent.as_ref(),
            delivered: raw.delivered.as_ref(),
            sent_body: self.sent_body.map(|size| Body { prefix: &sent_prefix, size, file: &sent_name }),
            delivered_body: self.delivered_body.map(|size| Body { prefix: &delivered_prefix, size, file: &delivered_name }),
        };
        let text = render::exchange_text_changed(&changed, &ExchangeView {
            seq: raw.seq,
            client: &raw.client,
            host: &raw.host,
            upstream: &raw.upstream,
            proto: &raw.proto,
            start: self.start,
            headers_at: self.headers_at,
            end: Some(end),
            notes: &raw.notes,
            conn: raw.conn,
            stream: raw.stream,
            identity: raw.identity.as_deref(),
            timings: raw.timings,
            incomplete,
            unfinished: false,
            method: &raw.method,
            url: &raw.url,
            req_headers: &raw.req_headers,
            req_headers_normalised: raw.req_headers_normalised,
            req_head: self.meta.req_head_raw.as_deref().zip(raw.req_head.as_deref()),
            req_body: Body { prefix: &req_prefix, size: raw.req_bytes, file: &req_name },
            req_trailers: &raw.req_trailers,
            response: self.headers_at.map(|_| ResponseView {
                status: raw.status,
                headers: &raw.res_headers,
                body: Body { prefix: &res_prefix, size: raw.res_bytes, file: &res_name },
                trailers: &raw.res_trailers,
            }),
            error: raw.error.as_deref(),
        });
        let text = with_ws_section(text, dir, raw.seq, &raw.res_headers);
        let written = private_file(&dir.join(&txt_name)).and_then(|mut f| f.write_all(text.as_bytes()));
        if written.is_ok() {
            self.session.wrote(&txt_name);
        }
        late_failure(&txt_name, written, &mut raw);

        let appended = self.session.append(
            &HttpLine {
            seq: raw.seq,
            t: raw.start.clone(),
            kind: "http",
            client: &raw.client,
            host: &raw.host,
            role: "proxy",
            method: &raw.method,
            url: &raw.url,
            status: raw.status,
            ms: render::millis(self.start, end),
            req_bytes: raw.req_bytes,
            res_bytes: raw.res_bytes,
            proto: &raw.proto,
            upstream: &raw.upstream,
            conn: raw.conn,
            stream: raw.stream,
            repeat_of: raw.repeat_of,
            file: txt_name,
            raw: raw_name,
            err: raw.error.as_deref(),
            incomplete,
            rules: &raw.rules,
            },
            true,
        );
        match recording_failed {
            Some(failure) => Err(io::Error::other(format!("recording failed: {failure}"))),
            None => appended,
        }
    }
}

impl Drop for ExchangeWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            // Nobody is left to tell if this fails.
            let _ = self.write_out(Outcome::Incomplete);
        }
    }
}

/// As much of a body's file as the readable layer may show; nothing when it is not there.
fn body_prefix(path: &Path) -> Vec<u8> {
    let mut prefix = Vec::new();
    // Read from a session that may be somebody else's: only what is a regular file.
    let _ = crate::files::open_regular(path).and_then(|f| f.take(BODY_PREFIX as u64).read_to_end(&mut prefix));
    prefix
}

/// How much of a WebSocket's frames is read to list its messages in `http/NNNNNN.txt`:
/// the file is for reading, and a connection can go on for days.
const WS_TEXT_FRAMES: usize = 2000;
const WS_TEXT_BYTES: u64 = 8 << 20;

/// The lines of `raw/ws/NNNNNN.jsonl`, and whether more follow than `limit` (frames, bytes
/// of the file) let through. `None` when there is no such file.
fn read_ws_frames(dir: &Path, seq: u64, limit: Option<(usize, u64)>) -> io::Result<Option<(Vec<serde_json::Value>, bool)>> {
    let file = match crate::files::open_regular(&dir.join(crate::ws::file_name(seq))) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut lines = io::BufReader::new(file);
    let (mut frames, mut line, mut read) = (Vec::new(), Vec::new(), 0u64);
    loop {
        if limit.is_some_and(|(count, bytes)| frames.len() >= count || read >= bytes) {
            let more = !io::BufRead::fill_buf(&mut lines)?.is_empty();
            return Ok(Some((frames, more)));
        }
        line.clear();
        let n = io::BufRead::read_until(&mut lines, b'\n', &mut line)?;
        if n == 0 {
            return Ok(Some((frames, false)));
        }
        read += n as u64;
        // A line without its end is one the proxy was killed in the middle of.
        if let Some(text) = line.strip_suffix(b"\n")
            && let Ok(frame) = serde_json::from_slice(text)
        {
            frames.push(frame);
        }
    }
}

/// `text` (an exchange) with the list of its WebSocket messages after it, when it has any
/// on record: as many as [`WS_TEXT_FRAMES`] and [`render::TEXT_CAP`] allow.
fn with_ws_section(mut text: String, dir: &Path, seq: u64, res_headers: &[Header]) -> String {
    if let Ok(Some((frames, more))) = read_ws_frames(dir, seq, Some((WS_TEXT_FRAMES, WS_TEXT_BYTES))) {
        // The list shows the beginning of each message and stops at the text cap: no more
        // is kept, however far the messages inflate (this runs on the proxy's own task).
        let keep = crate::ws::Keep { each: render::WS_MESSAGE_SHOWN, total: WS_TEXT_BYTES as usize, inflate: 64 << 20 };
        let messages = crate::ws::messages(&frames, crate::ws::deflate_negotiated(res_headers), keep);
        text.push('\n');
        text.push_str(&render::websocket_text(&messages, &crate::ws::file_name(seq), Some(render::TEXT_CAP), more));
    }
    text
}

/// One exchange or tunnel of a session, as its index tells it.
#[derive(Debug, Clone)]
pub struct IndexEntry {
    pub seq: u64,
    /// `http` or `tunnel`.
    pub kind: String,
    /// The line as it stands in the file. For an exchange that began and never finished
    /// there is no such line: this is then `json` as text.
    pub line: String,
    /// An exchange that never finished has `"unfinished":true` and `"incomplete":true`, no
    /// `ms` and no `file`; its status and byte counts are what had reached the disk.
    pub json: serde_json::Value,
}

/// Reads a session directory: for `show`, `grep`, and later the window.
pub struct SessionReader {
    dir: PathBuf,
}

impl SessionReader {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The index, in `seq` order: one entry per exchange and per tunnel. A last line cut
    /// short (the proxy was killed while writing it) is left out. An exchange that began
    /// and has no line for its end (it is still in flight, or the proxy died first) is
    /// there as an `http` entry marked `unfinished`, made from what is on disk.
    pub fn entries(&self) -> io::Result<Vec<IndexEntry>> {
        // A `ws` line carries the number of the exchange it belongs to and is no entry;
        // neither is the line of a breakpoint that held it.
        let lines: Vec<IndexEntry> = self.lines()?.into_iter().filter(|e| e.kind != "ws" && e.kind != "breakpoint").collect();
        let finished: std::collections::HashSet<u64> = lines.iter().filter(|e| e.kind != "begin").map(|e| e.seq).collect();
        let mut entries: Vec<IndexEntry> = lines
            .into_iter()
            .filter_map(|entry| match entry.kind.as_str() {
                "begin" if finished.contains(&entry.seq) => None,
                "begin" => Some(self.unfinished(&entry)),
                _ => Some(entry),
            })
            .collect();
        entries.sort_by_key(|e| e.seq);
        Ok(entries)
    }

    fn size(&self, seq: u64, ext: &str) -> u64 {
        fs::metadata(self.path("raw", seq, ext)).map_or(0, |m| m.len())
    }

    /// The entry for an exchange of which only the beginning is in the index.
    fn unfinished(&self, begin: &IndexEntry) -> IndexEntry {
        let seq = begin.seq;
        let mut json = serde_json::Map::new();
        let copy = |json: &mut serde_json::Map<String, serde_json::Value>, key: &str| {
            if let Some(value) = begin.json.get(key) {
                json.insert(key.to_string(), value.clone());
            }
        };
        for key in ["seq", "t"] {
            copy(&mut json, key);
        }
        json.insert("kind".into(), "http".into());
        for key in ["client", "host"] {
            copy(&mut json, key);
        }
        json.insert("role".into(), "proxy".into());
        for key in ["method", "url"] {
            copy(&mut json, key);
        }
        json.insert("status".into(), self.raw(seq).map_or(0, |raw| raw.status).into());
        json.insert("req_bytes".into(), self.size(seq, "req").into());
        json.insert("res_bytes".into(), self.size(seq, "res").into());
        for key in ["proto", "upstream", "conn", "stream", "raw"] {
            copy(&mut json, key);
        }
        json.insert("incomplete".into(), true.into());
        json.insert("unfinished".into(), true.into());
        let json = serde_json::Value::Object(json);
        IndexEntry { seq, kind: "http".to_string(), line: json.to_string(), json }
    }

    /// Every whole line of `index.jsonl`, `begin` lines too, in the file's order.
    fn lines(&self) -> io::Result<Vec<IndexEntry>> {
        let index = fs::read(self.dir.join("index.jsonl"))?;
        Ok(String::from_utf8_lossy(&index)
            .lines()
            .filter_map(|line| {
                let json: serde_json::Value = serde_json::from_str(line).ok()?;
                Some(IndexEntry {
                    seq: json.get("seq")?.as_u64()?,
                    kind: json.get("kind")?.as_str()?.to_string(),
                    line: line.to_string(),
                    json,
                })
            })
            .collect())
    }

    fn path(&self, dir: &str, seq: u64, ext: &str) -> PathBuf {
        self.dir.join(format!("{dir}/{seq:06}.{ext}"))
    }

    /// `http/NNNNNN.txt`: the exchange as text. An exchange that never finished has no such
    /// file; its text is made here from what is in `raw/`, and says so.
    pub fn detail(&self, seq: u64) -> io::Result<String> {
        match fs::read_to_string(self.path("http", seq, "txt")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => self.unfinished_detail(seq).ok_or(e),
            read => read,
        }
    }

    fn unfinished_detail(&self, seq: u64) -> Option<String> {
        let raw = self.raw(seq).ok().filter(|raw| raw.outcome == IN_FLIGHT)?;
        let time = |text: &str| OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok();
        let start = time(&raw.start)?;
        let prefix = |ext: &str| {
            let mut prefix = Vec::new();
            let _ = File::open(self.path("raw", seq, ext)).and_then(|f| f.take(BODY_PREFIX as u64).read_to_end(&mut prefix));
            prefix
        };
        let (req_prefix, res_prefix) = (prefix("req"), prefix("res"));
        let (req_name, res_name) = (format!("raw/{seq:06}.req"), format!("raw/{seq:06}.res"));
        // The note the in-flight file carries about itself is for whoever reads that file.
        let notes: Vec<String> = raw.notes.iter().filter(|note| !note.starts_with("in flight: ")).cloned().collect();
        let req_head = raw.req_head.as_deref().and_then(|name| Some((fs::read(self.dir.join(name)).ok()?, name)));
        let (sent_name, delivered_name) = (format!("raw/{seq:06}.req.sent.bin"), format!("raw/{seq:06}.res.delivered.bin"));
        let (sent_path, delivered_path) = (self.sent_body_path(seq), self.delivered_body_path(seq));
        let (sent_prefix, delivered_prefix) = (body_prefix(&sent_path), body_prefix(&delivered_path));
        let size = |path: &Path| fs::metadata(path).ok().map(|m| m.len());
        let changed = render::Changed {
            rules: &raw.rules,
            sent: raw.sent.as_ref(),
            delivered: raw.delivered.as_ref(),
            sent_body: size(&sent_path).map(|size| Body { prefix: &sent_prefix, size, file: &sent_name }),
            delivered_body: size(&delivered_path).map(|size| Body { prefix: &delivered_prefix, size, file: &delivered_name }),
        };
        let text = render::exchange_text_changed(&changed, &ExchangeView {
            seq,
            client: &raw.client,
            host: &raw.host,
            upstream: &raw.upstream,
            proto: &raw.proto,
            start,
            headers_at: raw.headers_at.as_deref().and_then(time),
            end: None,
            notes: &notes,
            conn: raw.conn,
            stream: raw.stream,
            identity: raw.identity.as_deref(),
            timings: raw.timings,
            incomplete: true,
            unfinished: true,
            method: &raw.method,
            url: &raw.url,
            req_headers: &raw.req_headers,
            req_headers_normalised: raw.req_headers_normalised,
            req_head: req_head.as_ref().map(|(bytes, name)| (bytes.as_slice(), *name)),
            req_body: Body { prefix: &req_prefix, size: self.size(seq, "req"), file: &req_name },
            req_trailers: &raw.req_trailers,
            response: raw.headers_at.as_ref().map(|_| ResponseView {
                status: raw.status,
                headers: &raw.res_headers,
                body: Body { prefix: &res_prefix, size: self.size(seq, "res"), file: &res_name },
                trailers: &raw.res_trailers,
            }),
            error: raw.error.as_deref(),
        });
        Some(with_ws_section(text, &self.dir, seq, &raw.res_headers))
    }

    /// `raw/NNNNNN.json` as it stands in the file.
    pub fn raw_json(&self, seq: u64) -> io::Result<String> {
        // Looked at first: in a directory somebody else made, the name may be a FIFO.
        String::from_utf8(crate::files::read_regular(&self.path("raw", seq, "json"))?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    /// `raw/NNNNNN.json`, parsed: header values are the bytes that were sent.
    pub fn raw(&self, seq: u64) -> io::Result<RawExchange> {
        serde_json::from_str(&self.raw_json(seq)?).map_err(json_error)
    }

    /// Where the request body's bytes are. The file is absent when the body was empty.
    pub fn request_body_path(&self, seq: u64) -> PathBuf {
        self.path("raw", seq, "req")
    }

    /// Where the response body's bytes are. The file is absent when the body was empty.
    pub fn response_body_path(&self, seq: u64) -> PathBuf {
        self.path("raw", seq, "res")
    }

    /// Where the request body is as it left for the site, when a rule changed it. The file
    /// is absent when none did.
    pub fn sent_body_path(&self, seq: u64) -> PathBuf {
        self.path("raw", seq, "req.sent.bin")
    }

    /// Where the response body is as the client got it, when a rule changed it. The file
    /// is absent when none did.
    pub fn delivered_body_path(&self, seq: u64) -> PathBuf {
        self.path("raw", seq, "res.delivered.bin")
    }

    /// Where the WebSocket frames of an exchange are (`raw/ws/NNNNNN.jsonl`). The file is
    /// there for an exchange that was upgraded to WebSocket while frames were recorded, and
    /// for no other.
    pub fn ws_path(&self, seq: u64) -> PathBuf {
        self.dir.join(crate::ws::file_name(seq))
    }

    /// The lines of `raw/ws/NNNNNN.jsonl`, parsed: one per frame, in the order the frames
    /// passed. Empty when there is no file; a last line cut short is left out. The whole
    /// file is read: for a long connection, read [`Self::ws_path`] line by line instead.
    pub fn ws_frames(&self, seq: u64) -> io::Result<Vec<serde_json::Value>> {
        Ok(read_ws_frames(&self.dir, seq, None)?.map_or_else(Vec::new, |(frames, _)| frames))
    }

    /// The WebSocket messages of an exchange: its frames joined, and inflated when the
    /// site's answer agreed to permessage-deflate. Empty when it has no frames. `keep` is
    /// how much of them the caller holds ([`crate::ws::Keep`]): what is beyond it is cut
    /// and marked so.
    pub fn ws_messages(&self, seq: u64, keep: crate::ws::Keep) -> io::Result<Vec<crate::ws::Message>> {
        let frames = self.ws_frames(seq)?;
        if frames.is_empty() {
            return Ok(Vec::new());
        }
        let deflate = self.raw(seq).is_ok_and(|raw| crate::ws::deflate_negotiated(&raw.res_headers));
        Ok(crate::ws::messages(&frames, deflate, keep))
    }

    /// Every WebSocket message of an exchange as text: the list that ends its
    /// `http/NNNNNN.txt`, without that file's limit on how many are shown. `NotFound` for
    /// an exchange that was no WebSocket.
    pub fn ws_text(&self, seq: u64) -> io::Result<String> {
        if !self.ws_path(seq).is_file() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("exchange {seq} has no WebSocket frames (no {})", crate::ws::file_name(seq))));
        }
        Ok(render::websocket_text(&self.ws_messages(seq, crate::ws::Keep::VIEW)?, &crate::ws::file_name(seq), None, false))
    }

    /// The client connections on record, by number, in order. None in a session recorded
    /// before connections were.
    pub fn connections(&self) -> io::Result<Vec<u64>> {
        let entries = match fs::read_dir(self.dir.join(crate::connstore::CONN_DIR)) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut ids: Vec<u64> = entries
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                let digits = name.strip_suffix(".json")?;
                (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then(|| digits.parse().ok())?
            })
            .collect();
        ids.sort_unstable();
        Ok(ids)
    }

    /// `raw/conn/NNNNNN.json` as it stands in the file: what the client sent first on the
    /// connection, what the proxy answered, and (HTTP/2) what the client told about itself.
    pub fn connection_json(&self, id: u64) -> io::Result<String> {
        fs::read_to_string(self.path(crate::connstore::CONN_DIR, id, "json"))
    }

    /// `raw/conn/NNNNNN.events.jsonl`, parsed: the handshake's events and every HTTP/2
    /// frame and stream state change, in order. Empty for a connection that had none; a
    /// last line cut short (the proxy was killed while writing it) is left out.
    pub fn connection_events(&self, id: u64) -> io::Result<Vec<serde_json::Value>> {
        let events = match fs::read(self.path(crate::connstore::CONN_DIR, id, "events.jsonl")) {
            Ok(events) => events,
            // No events is no file; no connection is an error.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return fs::metadata(self.path(crate::connstore::CONN_DIR, id, "json")).map(|_| Vec::new()),
            Err(e) => return Err(e),
        };
        Ok(String::from_utf8_lossy(&events).lines().filter_map(|line| serde_json::from_str(line).ok()).collect())
    }

    /// Where `raw/conn/NNNNNN.events.jsonl` is, for a reader that takes it line by line:
    /// the log of a long HTTP/2 connection is large. The file is absent when the connection
    /// had no events.
    pub fn connection_events_path(&self, id: u64) -> PathBuf {
        self.path(crate::connstore::CONN_DIR, id, "events.jsonl")
    }

    /// `tls/NNNNNN.txt`: the connection as text.
    pub fn connection_text(&self, id: u64) -> io::Result<String> {
        fs::read_to_string(self.path(crate::connstore::TEXT_DIR, id, "txt"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashSet, VecDeque};
    use std::os::unix::fs::PermissionsExt;
    use time::macros::datetime;

    /// A clock that answers with these offsets (ms after 10:00:00 UTC) in turn, then repeats
    /// the last.
    fn scripted(ms: &[i64]) -> Clock {
        let times = Mutex::new(ms.iter().copied().collect::<VecDeque<_>>());
        Box::new(move || {
            let mut times = times.lock().unwrap();
            let ms = if times.len() > 1 { times.pop_front().unwrap() } else { times[0] };
            datetime!(2026-11-29 10:00:00 UTC) + time::Duration::milliseconds(ms)
        })
    }

    fn session(ms: &[i64]) -> (tempfile::TempDir, Arc<Session>) {
        let tmp = tempfile::tempdir().unwrap();
        let s = Session::create_with_clock(&tmp.path().join("s"), scripted(ms)).unwrap();
        (tmp, s)
    }

    fn meta(method: &str, url: &str, headers: &[(&str, &[u8])]) -> ExchangeMeta {
        ExchangeMeta {
            client: "127.0.0.1:50000".into(),
            host: "example.com".into(),
            method: method.into(),
            url: url.into(),
            proto: "HTTP/1.1".into(),
            upstream: "profile:chrome_149".into(),
            req_headers: headers.iter().map(|(n, v)| Header::new(n, v)).collect(),
            req_headers_normalised: false,
            req_head_raw: None,
            conn: None,
            stream: None,
        }
    }

    fn read(s: &Session, name: &str) -> Vec<u8> {
        std::fs::read(s.dir().join(name)).unwrap()
    }

    fn text(s: &Session, name: &str) -> String {
        String::from_utf8(read(s, name)).unwrap()
    }

    /// The index lines of exchanges that finished and of tunnels: without the `begin` lines.
    fn index(s: &Session) -> Vec<serde_json::Value> {
        ended(s).iter().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    fn ended(s: &Session) -> Vec<String> {
        text(s, "index.jsonl").lines().filter(|l| !l.contains("\"kind\":\"begin\"")).map(str::to_string).collect()
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// One GET answered 200 with this response.
    fn get(s: &Arc<Session>, res_headers: &[(&str, &[u8])], body: &[u8]) -> u64 {
        let mut x = s.begin(meta("GET", "http://example.com/", &[("Host", b"example.com")])).unwrap();
        x.response_head(200, res_headers.iter().map(|(n, v)| Header::new(n, v)).collect());
        x.response_body(body).unwrap();
        let seq = x.seq();
        x.finish(Outcome::Complete).unwrap();
        seq
    }

    #[test]
    fn writes_all_three_layers_with_exact_values() {
        let (_tmp, s) = session(&[0, 120, 150]);
        let headers: &[(&str, &[u8])] = &[("Host", b"example.com"), ("Content-Type", b"application/json"), ("X-b", b"2")];
        let mut x = s.begin(meta("POST", "http://example.com/api?a=1&b=<2>", headers)).unwrap();
        assert_eq!(x.seq(), 1);
        x.request_body(b"{\"a\"").unwrap();
        x.request_body(b":1}").unwrap();
        x.response_head(
            201,
            vec![Header::new("content-type", b"text/plain"), Header::new("set-cookie", b"a=1"), Header::new("set-cookie", b"b=2")],
        );
        x.note("upstream header order differs: Cookie");
        x.response_body(b"crea").unwrap();
        x.response_body(b"ted").unwrap();
        assert_eq!(s.count(), 0);
        x.finish(Outcome::Complete).unwrap();
        assert_eq!(s.count(), 1);

        // The line for its end, after the `begin` line it was given when it started.
        assert_eq!(text(&s, "index.jsonl").lines().count(), 2);
        assert_eq!(
            ended(&s),
            ["{\"seq\":1,\"t\":\"2026-11-29T10:00:00.000Z\",\"kind\":\"http\",\"client\":\"127.0.0.1:50000\",\
             \"host\":\"example.com\",\"role\":\"proxy\",\"method\":\"POST\",\"url\":\"http://example.com/api?a=1&b=<2>\",\
             \"status\":201,\"ms\":150,\"req_bytes\":7,\"res_bytes\":7,\"proto\":\"HTTP/1.1\",\
             \"upstream\":\"profile:chrome_149\",\"file\":\"http/000001.txt\",\"raw\":\"raw/000001.json\"}"]
        );
        assert_eq!(read(&s, "raw/000001.req"), b"{\"a\":1}");
        assert_eq!(read(&s, "raw/000001.res"), b"created");
        assert_eq!(
            text(&s, "http/000001.txt"),
            "#1  client 127.0.0.1:50000  host example.com  role proxy  upstream profile:chrome_149  HTTP/1.1
10:00:00.000  →  10:00:00.150  (150 ms, headers after 120 ms)
note: upstream header order differs: Cookie

>>> REQUEST (as the client sent it)
POST http://example.com/api?a=1&b=<2>
Host: example.com
Content-Type: application/json
X-b: 2

{
  \"a\": 1
}

<<< RESPONSE (header names and order as the upstream client returned them)
201
content-type: text/plain
set-cookie: a=1
set-cookie: b=2

created
"
        );

        let raw: serde_json::Value = serde_json::from_slice(&read(&s, "raw/000001.json")).unwrap();
        let want = serde_json::json!({
            "seq": 1,
            "start": "2026-11-29T10:00:00.000Z",
            "headers_at": "2026-11-29T10:00:00.120Z",
            "end": "2026-11-29T10:00:00.150Z",
            "client": "127.0.0.1:50000",
            "host": "example.com",
            "method": "POST",
            "url": "http://example.com/api?a=1&b=<2>",
            "proto": "HTTP/1.1",
            "upstream": "profile:chrome_149",
            "req_headers": [["Host", "example.com"], ["Content-Type", "application/json"], ["X-b", "2"]],
            "req_headers_normalised": false,
            "status": 201,
            "res_headers": [["content-type", "text/plain"], ["set-cookie", "a=1"], ["set-cookie", "b=2"]],
            "res_headers_normalised": true,
            "req_bytes": 7,
            "res_bytes": 7,
            "outcome": "complete",
            "error": null,
            "notes": ["upstream header order differs: Cookie"],
            "timings": {"blocked": null, "dns": null, "connect": null, "tls": null, "send": null, "wait": null, "receive": null},
        });
        assert_eq!(raw, want);
        // Key order is part of the format too.
        let keys: Vec<&String> = raw.as_object().unwrap().keys().collect();
        let want_keys: Vec<&String> = want.as_object().unwrap().keys().collect();
        assert_eq!(keys, want_keys);
    }

    /// Every file of the session, by name.
    fn files(s: &Session) -> Vec<String> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() { walk(root, &path, out) } else { out.push(path.strip_prefix(root).unwrap().to_string_lossy().into_owned()) }
            }
        }
        let mut out = Vec::new();
        walk(s.dir(), s.dir(), &mut out);
        out.sort();
        out
    }

    #[test]
    fn what_begins_while_recording_is_off_is_not_written_and_takes_no_number() {
        let (_tmp, s) = session(&[0]);
        let mut lines = s.subscribe();
        assert!(s.recording());
        assert_eq!(get(&s, &[], b"one"), 1);
        // In flight when the switch is thrown: recorded to its end.
        let mut flying = s.begin(meta("POST", "http://example.com/flying", &[])).unwrap();
        assert!(flying.recorded() && flying.seq() == 2);

        s.set_recording(false);
        s.set_recording(false);
        assert!(!s.recording());
        let (files_before, index_before) = (files(&s), text(&s, "index.jsonl"));
        assert!(index_before.ends_with("{\"kind\":\"recording\",\"on\":false}\n"), "{index_before}");

        // Everything an exchange can say, said to one that began while recording is off.
        let mut head = meta("POST", "http://example.com/unseen", &[("Host", b"example.com")]);
        head.req_head_raw = Some(b"POST /unseen HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec());
        let mut x = s.begin(head).unwrap();
        assert!(!x.recorded());
        assert_eq!(x.seq(), 0);
        x.upstream_called();
        x.request_body(b"secret").unwrap();
        x.request_sent();
        x.request_trailers(vec![Header::new("x-t", b"1")]);
        x.identity("mirrored");
        x.note("a note");
        x.response_head(200, vec![Header::new("content-type", b"text/plain")]);
        x.response_body(b"answer").unwrap();
        x.response_done();
        x.response_trailers(vec![Header::new("x-t", b"2")]);
        x.recording_failed("raw/ws/000000.jsonl: nothing");
        x.finish(Outcome::Complete).unwrap();
        // One that fails, and one that is dropped where it stands.
        s.begin(meta("GET", "http://example.com/failed", &[])).unwrap().finish(Outcome::Failed("refused".into())).unwrap();
        drop(s.begin(meta("GET", "http://example.com/dropped", &[])).unwrap());
        assert_eq!((files(&s), text(&s, "index.jsonl")), (files_before, index_before.clone()));
        assert_eq!(s.count(), 1);
        assert!(!s.complained.load(Ordering::SeqCst));

        // What was in flight goes on to the disk, and ends there.
        flying.request_body(b"body").unwrap();
        flying.response_head(201, vec![]);
        flying.finish(Outcome::Complete).unwrap();
        assert_eq!(read(&s, "raw/000002.req"), b"body");
        assert!(text(&s, "index.jsonl").ends_with("\"file\":\"http/000002.txt\",\"raw\":\"raw/000002.json\"}\n"));

        // On again: the next number is the next number.
        let unseen = s.begin(meta("GET", "http://example.com/across", &[])).unwrap();
        s.set_recording(true);
        s.set_recording(true);
        assert_eq!(get(&s, &[], b"three"), 3);
        // One that began while it was off stays unrecorded when it ends after.
        unseen.finish(Outcome::Complete).unwrap();
        let kinds: Vec<String> = text(&s, "index.jsonl").lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["kind"].as_str().unwrap().to_string()).collect();
        assert_eq!(kinds, ["begin", "http", "begin", "recording", "http", "recording", "begin", "http"]);
        assert!(text(&s, "index.jsonl").contains("\n{\"kind\":\"recording\",\"on\":true}\n"));
        let reader = Session::open(s.dir()).unwrap();
        assert_eq!(reader.entries().unwrap().iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2, 3]);
        // Whoever follows the index is told of the switch, in its place.
        let mut told = Vec::new();
        while let Ok(line) = lines.try_recv() {
            told.push(line);
        }
        assert_eq!(told, text(&s, "index.jsonl").lines().collect::<Vec<_>>());
    }

    #[test]
    fn raw_bodies_are_byte_exact() {
        let (_tmp, s) = session(&[0]);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(br#"{"ok":true,"n":[1,2]}"#).unwrap();
        let packed = enc.finish().unwrap();
        get(&s, &[("Content-Type", b"application/json"), ("Content-Encoding", b"gzip")], &packed);
        assert_eq!(read(&s, "raw/000001.res"), packed);
        assert!(!s.dir().join("raw/000001.req").exists(), "an empty body leaves no file");
        let txt = text(&s, "http/000001.txt");
        assert!(txt.ends_with("\n{\n  \"ok\": true,\n  \"n\": [\n    1,\n    2\n  ]\n}\n"), "{txt}");
        assert_eq!(index(&s)[0]["res_bytes"], packed.len());
    }

    #[test]
    fn binary_body_placeholder_points_at_raw() {
        let (_tmp, s) = session(&[0]);
        let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff];
        get(&s, &[("content-type", b"image/png")], &png);
        assert!(text(&s, "http/000001.txt").ends_with("content-type: image/png\n\n[binary, 10 bytes, see raw/000001.res]\n"));
        assert_eq!(read(&s, "raw/000001.res"), png);
    }

    #[test]
    fn long_text_is_cut_in_txt_only() {
        let (_tmp, s) = session(&[0]);
        let mut x = s.begin(meta("GET", "http://example.com/", &[])).unwrap();
        x.response_head(200, vec![]);
        for _ in 0..300 {
            x.response_body(&[b'a'; 1024]).unwrap();
        }
        x.finish(Outcome::Complete).unwrap();
        assert_eq!(read(&s, "raw/000001.res"), vec![b'a'; 300 * 1024]);
        let txt = text(&s, "http/000001.txt");
        assert!(txt.ends_with("… 51200 more bytes in raw/000001.res\n"), "{}", &txt[txt.len() - 80..]);
        assert!(txt.len() < 300 * 1024);
        assert_eq!(index(&s)[0]["res_bytes"], 300 * 1024);
    }

    #[test]
    fn header_value_with_newline_is_escaped_in_txt_and_exact_in_json() {
        let (_tmp, s) = session(&[0]);
        let mut x = s.begin(meta("GET", "http://example.com/", &[("X-Evil", b"a\r\nInjected: 1")])).unwrap();
        x.response_head(200, vec![Header::new("x-res", b"b\nc")]);
        x.finish(Outcome::Complete).unwrap();
        let txt = text(&s, "http/000001.txt");
        assert!(txt.contains("\nX-Evil: a\\r\\nInjected: 1\n"), "{txt}");
        assert!(txt.contains("\nx-res: b\\nc\n"), "{txt}");
        assert!(!txt.contains("\nInjected: 1"));
        let raw = Session::open(s.dir()).unwrap().raw(1).unwrap();
        assert_eq!(raw.req_headers, vec![Header::new("X-Evil", b"a\r\nInjected: 1")]);
        assert_eq!(raw.res_headers, vec![Header::new("x-res", b"b\nc")]);
    }

    #[test]
    fn non_utf8_header_value_round_trips_through_json() {
        let (_tmp, s) = session(&[0]);
        let mut x = s.begin(meta("GET", "http://example.com/", &[("X-Bin", b"caf\xe9\xff"), ("X-Text", b"caf\xc3\xa9")])).unwrap();
        x.response_head(200, vec![Header::new("x-bin", b"\x80")]);
        x.finish(Outcome::Complete).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&read(&s, "raw/000001.json")).unwrap();
        assert_eq!(json["req_headers"], serde_json::json!([["X-Bin", {"base64": "Y2Fm6f8="}], ["X-Text", "café"]]));
        let raw = Session::open(s.dir()).unwrap().raw(1).unwrap();
        assert_eq!(raw.req_headers, vec![Header::new("X-Bin", b"caf\xe9\xff"), Header::new("X-Text", "café".as_bytes())]);
        assert_eq!(raw.res_headers, vec![Header::new("x-bin", b"\x80")]);
    }

    #[test]
    fn normalised_request_is_labelled() {
        let (_tmp, s) = session(&[0]);
        let mut m = meta("GET", "https://example.com/", &[(":method", b"GET"), (":authority", b"example.com")]);
        m.req_headers_normalised = true;
        m.proto = "HTTP/2.0".into();
        s.begin(m).unwrap().finish(Outcome::Complete).unwrap();
        let txt = text(&s, "http/000001.txt");
        assert!(
            txt.contains("\n>>> REQUEST (as the client sent it; header order normalised by the HTTP/2 server)\nGET https://example.com/\n:method: GET\n"),
            "{txt}"
        );
        let raw: serde_json::Value = serde_json::from_slice(&read(&s, "raw/000001.json")).unwrap();
        assert_eq!(raw["req_headers_normalised"], true);
        assert_eq!(index(&s)[0]["proto"], "HTTP/2.0");
    }

    #[test]
    fn dropped_writer_is_recorded_incomplete() {
        let (_tmp, s) = session(&[0, 10, 25]);
        {
            let mut x = s.begin(meta("GET", "http://example.com/big", &[])).unwrap();
            x.response_head(200, vec![Header::new("content-length", b"100")]);
            x.response_body(b"partial").unwrap();
        }
        let lines = index(&s);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["incomplete"], true);
        assert_eq!(lines[0]["status"], 200);
        assert_eq!(lines[0]["res_bytes"], 7);
        assert!(lines[0].get("err").is_none());
        assert_eq!(read(&s, "raw/000001.res"), b"partial");
        let raw: serde_json::Value = serde_json::from_slice(&read(&s, "raw/000001.json")).unwrap();
        assert_eq!(raw["outcome"], "incomplete");
        let txt = text(&s, "http/000001.txt");
        assert!(txt.contains("\nincomplete: the exchange ended before it was delivered in full\n"), "{txt}");
        assert!(txt.ends_with("\npartial\n"));
    }

    #[test]
    fn failed_exchange_carries_its_error() {
        let (_tmp, s) = session(&[0, 40]);
        let x = s.begin(meta("GET", "http://example.com/", &[("Host", b"example.com")])).unwrap();
        x.finish(Outcome::Failed("connection refused\nby peer".into())).unwrap();
        let lines = index(&s);
        assert_eq!(lines[0]["err"], "connection refused\nby peer");
        assert_eq!(lines[0]["status"], 0);
        assert_eq!(lines[0]["ms"], 40);
        assert!(lines[0].get("incomplete").is_none());
        let txt = text(&s, "http/000001.txt");
        assert!(txt.ends_with("\nHost: example.com\n\n<<< ERROR\nconnection refused\nby peer\n"), "{txt}");
        assert!(!txt.contains("<<< RESPONSE"));
        let raw = Session::open(s.dir()).unwrap().raw(1).unwrap();
        assert_eq!(raw.outcome, "failed");
        assert_eq!(raw.error.as_deref(), Some("connection refused\nby peer"));
        assert_eq!(raw.headers_at, None);
    }

    #[test]
    fn index_line_appears_after_its_files() {
        let (_tmp, s) = session(&[0]);
        let mut rx = s.subscribe();
        get(&s, &[], b"hi");
        let begin = rx.try_recv().unwrap();
        assert!(begin.contains("\"kind\":\"begin\""), "{begin}");
        let line = rx.try_recv().unwrap();
        assert!(!line.ends_with('\n'));
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(s.dir().join(v["file"].as_str().unwrap()).is_file());
        assert!(s.dir().join(v["raw"].as_str().unwrap()).is_file());
        assert_eq!(text(&s, "index.jsonl"), format!("{begin}\n{line}\n"));

        // Seen from outside too: whenever a line can be read from the index, its files are there.
        let dir = s.dir().to_path_buf();
        let watcher = std::thread::spawn(move || {
            let mut seen = 0;
            // Two lines for each of the 201 exchanges: its beginning and its end.
            while seen < 402 {
                let index = std::fs::read_to_string(dir.join("index.jsonl")).unwrap();
                let lines: Vec<&str> = index.lines().collect();
                for line in &lines[seen.min(lines.len())..] {
                    let v: serde_json::Value = serde_json::from_str(line).unwrap();
                    if v["kind"] != "begin" {
                        assert!(dir.join(v["file"].as_str().unwrap()).is_file());
                    }
                    assert!(dir.join(v["raw"].as_str().unwrap()).is_file());
                }
                seen = lines.len();
            }
        });
        for _ in 0..200 {
            get(&s, &[], b"hi");
        }
        watcher.join().unwrap();
    }

    #[test]
    fn concurrent_exchanges_get_distinct_seq_and_whole_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let s = Session::create(&tmp.path().join("s")).unwrap();
        let threads: Vec<_> = (0..50)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for _ in 0..20 {
                        get(&s, &[("content-type", b"text/plain")], b"body");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let lines = index(&s);
        assert_eq!(lines.len(), 1000);
        let seqs: HashSet<u64> = lines.iter().map(|l| l["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs.len(), 1000);
        assert_eq!(seqs.iter().min(), Some(&1));
        assert_eq!(seqs.iter().max(), Some(&1000));
        assert_eq!(s.count(), 1000);
        assert_eq!(std::fs::read_dir(s.dir().join("http")).unwrap().count(), 1000);
    }

    #[test]
    fn directory_and_files_are_private() {
        let (_tmp, s) = session(&[0]);
        let mut x = s.begin(meta("POST", "http://example.com/", &[])).unwrap();
        x.request_body(b"secret").unwrap();
        x.response_head(200, vec![]);
        x.response_body(b"secret").unwrap();
        x.finish(Outcome::Complete).unwrap();
        for d in ["", "raw", "http"] {
            assert_eq!(mode(&s.dir().join(d)), 0o700, "{d}");
        }
        for f in ["index.jsonl", "raw/000001.json", "raw/000001.req", "raw/000001.res", "http/000001.txt"] {
            assert_eq!(mode(&s.dir().join(f)), 0o600, "{f}");
        }
    }

    #[test]
    fn a_failed_write_marks_the_exchange_and_still_reaches_the_index() {
        let (_tmp, s) = session(&[0, 10, 20]);
        let raw_dir = s.dir().join("raw");
        let mut x = s.begin(meta("GET", "http://example.com/a", &[("Host", b"example.com")])).unwrap();
        x.response_head(200, vec![Header::new("content-type", b"text/plain")]);
        // From here on nothing can be created in raw/ (a full disk behaves the same way).
        std::fs::set_permissions(&raw_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let _ = x.response_body(b"lost");
        let _ = x.response_body(b" too");
        let finished = x.finish(Outcome::Complete);
        std::fs::set_permissions(&raw_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(finished.is_err(), "the caller is told as well");

        let lines = index(&s);
        assert_eq!(lines.len(), 1, "the exchange has an index line all the same");
        let err = lines[0]["err"].as_str().expect("the line says that the recording failed");
        assert!(err.starts_with("recording failed: "), "{err}");
        assert_eq!(lines[0]["status"], 200);
        assert_eq!(lines[0]["res_bytes"], 0, "bytes that are not in raw/ are not counted as recorded");
        // The readable file is in http/, which was writable: it says the same.
        let txt = text(&s, "http/000001.txt");
        assert!(txt.contains("\n<<< ERROR\nrecording failed: "), "{txt}");
        assert_eq!(s.count(), 1);
    }

    #[test]
    fn an_exchange_is_on_disk_from_its_start_and_readable_if_it_never_ends() {
        let (_tmp, s) = session(&[0, 30]);
        let mut x = s.begin(meta("POST", "http://example.com/up", &[("Host", b"example.com"), ("X-a", b"1")])).unwrap();
        x.request_body(b"sent so far").unwrap();

        // Before anything else happens: the request is in raw/ and the index knows of it.
        let begun: Vec<serde_json::Value> = text(&s, "index.jsonl").lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(begun.len(), 1);
        assert_eq!(
            begun[0],
            serde_json::json!({
                "seq": 1, "t": "2026-11-29T10:00:00.000Z", "kind": "begin", "client": "127.0.0.1:50000", "host": "example.com",
                "method": "POST", "url": "http://example.com/up", "proto": "HTTP/1.1", "upstream": "profile:chrome_149",
                "raw": "raw/000001.json"
            })
        );
        assert_eq!(s.count(), 0, "a begin line is not a finished exchange");
        let r = Session::open(s.dir()).unwrap();
        let raw = r.raw(1).unwrap();
        assert_eq!(raw.outcome, "in flight");
        assert_eq!(raw.end, None);
        assert_eq!(raw.req_headers, vec![Header::new("Host", b"example.com"), Header::new("X-a", b"1")]);
        assert_eq!(mode(&s.dir().join("raw/000001.json")), 0o600);

        // The response head reaches the disk when it arrives, not when the body has ended.
        x.response_head(200, vec![Header::new("content-type", b"text/plain")]);
        x.response_body(b"partial").unwrap();
        let raw = r.raw(1).unwrap();
        assert_eq!((raw.status, raw.outcome.as_str()), (200, "in flight"));
        assert_eq!(raw.res_headers, vec![Header::new("content-type", b"text/plain")]);
        assert_eq!(raw.headers_at.as_deref(), Some("2026-11-29T10:00:00.030Z"));

        // kill -9: the writer never gets to finish, nor to be dropped.
        std::mem::forget(x);
        let entries = r.entries().unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!((e.seq, e.kind.as_str()), (1, "http"));
        assert_eq!(e.json["unfinished"], true);
        assert_eq!(e.json["incomplete"], true);
        assert_eq!(e.json["status"], 200);
        assert_eq!((e.json["req_bytes"].as_u64(), e.json["res_bytes"].as_u64()), (Some(11), Some(7)));
        assert_eq!(e.json["url"], "http://example.com/up");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&e.line).unwrap(), e.json);
        let detail = r.detail(1).unwrap();
        assert!(detail.contains("\nunfinished: "), "{detail}");
        assert!(detail.contains("\nPOST http://example.com/up\nHost: example.com\nX-a: 1\n\nsent so far\n"), "{detail}");
        assert!(detail.ends_with("\n200\ncontent-type: text/plain\n\npartial\n"), "{detail}");
        assert!(!detail.contains("→  10:"), "an end time nobody recorded must not be shown: {detail}");
    }

    #[test]
    fn a_finished_exchange_replaces_its_begin_line_for_readers() {
        let (_tmp, s) = session(&[0, 10, 20]);
        let mut rx = s.subscribe();
        get(&s, &[], b"hi");
        let lines: Vec<String> = text(&s, "index.jsonl").lines().map(str::to_string).collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"kind\":\"begin\"") && lines[1].contains("\"kind\":\"http\""), "{lines:?}");
        // Subscribers get every index line as written.
        assert_eq!([rx.try_recv().unwrap(), rx.try_recv().unwrap()], [lines[0].clone(), lines[1].clone()]);
        let entries = Session::open(s.dir()).unwrap().entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].line, lines[1]);
        assert!(entries[0].json.get("unfinished").is_none());
        let raw = Session::open(s.dir()).unwrap().raw(1).unwrap();
        assert_eq!((raw.outcome.as_str(), raw.end.is_some()), ("complete", true));
        assert!(raw.notes.is_empty(), "{:?}", raw.notes);
        assert!(!s.dir().join("raw/000001.json.tmp").exists());
    }

    #[test]
    fn tunnel_is_one_index_line() {
        let (_tmp, s) = session(&[5000]);
        let mut rx = s.subscribe();
        s.tunnel(TunnelRecord {
            client: "127.0.0.1:50000".into(),
            host: "pinned.test:443".into(),
            reason: "passthrough".into(),
            via: None,
            conn: None,
            up_bytes: 10,
            down_bytes: 2000,
            ms: 1500,
        })
        .unwrap();
        let line = "{\"seq\":1,\"t\":\"2026-11-29T10:00:03.500Z\",\"kind\":\"tunnel\",\"client\":\"127.0.0.1:50000\",\
                    \"host\":\"pinned.test:443\",\"reason\":\"passthrough\",\"up_bytes\":10,\"down_bytes\":2000,\"ms\":1500}";
        assert_eq!(text(&s, "index.jsonl"), format!("{line}\n"));
        assert_eq!(rx.try_recv().unwrap(), line);
        // It takes a seq of its own: the next exchange is 2.
        assert_eq!(get(&s, &[], b""), 2);
        assert_eq!(s.count(), 2);
    }

    #[test]
    fn create_refuses_a_directory_that_already_holds_a_session() {
        let (_tmp, s) = session(&[0]);
        get(&s, &[], b"x");
        let err = Session::create(s.dir()).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(index(&s).len(), 1);
    }

    #[test]
    fn create_leaves_a_directory_that_is_somebody_elses_alone() {
        let tmp = tempfile::tempdir().unwrap();
        // Not empty and not a session: `--session ~/Documents` by mistake.
        let theirs = tmp.path().join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(theirs.join("notes.txt"), b"x").unwrap();
        let err = Session::create(&theirs).err().expect("a session was started in somebody's directory");
        assert!(err.to_string().contains("not empty"), "{err}");
        assert_eq!(mode(&theirs), 0o755, "its permissions were changed");
        let left: Vec<_> = std::fs::read_dir(&theirs).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["notes.txt"], "something was written into it");

        // Empty: it is used, as it is. What is made inside is private.
        let empty = tmp.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = Session::create(&empty).unwrap();
        assert_eq!(mode(&empty), 0o755, "a directory that was there keeps its permissions");
        assert_eq!((mode(&empty.join("raw")), mode(&empty.join("http")), mode(&empty.join("index.jsonl"))), (0o700, 0o700, 0o600));
        drop(s);

        // A file is not a directory.
        let file = tmp.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(Session::create(&file).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"x");

        // One that is not there is made, private, with what is missing above it.
        let new = tmp.path().join("a/b/new");
        Session::create(&new).unwrap();
        assert_eq!(mode(&new), 0o700);
    }

    #[test]
    fn reader_lists_and_loads() {
        let (_tmp, s) = session(&[0]);
        // Finished out of order: 2 before 1.
        let mut first = s.begin(meta("GET", "http://example.com/first", &[])).unwrap();
        let mut second = s.begin(meta("GET", "http://example.com/second", &[])).unwrap();
        second.response_head(204, vec![]);
        second.finish(Outcome::Complete).unwrap();
        first.response_head(200, vec![]);
        first.response_body(b"one").unwrap();
        first.finish(Outcome::Complete).unwrap();
        s.tunnel(TunnelRecord { client: "c".into(), host: "h:443".into(), reason: "not tls".into(), via: None, conn: None, up_bytes: 1, down_bytes: 2, ms: 3 }).unwrap();
        // A line cut short by a kill is skipped, not an error.
        let mut f = std::fs::OpenOptions::new().append(true).open(s.dir().join("index.jsonl")).unwrap();
        f.write_all(b"{\"seq\":9,\"t\":\"2026").unwrap();

        let r = Session::open(s.dir()).unwrap();
        assert_eq!(r.dir(), s.dir());
        let entries = r.entries().unwrap();
        assert_eq!(entries.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(entries.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["http", "http", "tunnel"]);
        assert_eq!(entries[0].json["url"], "http://example.com/first");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&entries[1].line).unwrap(), entries[1].json);
        assert_eq!(r.detail(1).unwrap(), text(&s, "http/000001.txt"));
        assert!(r.detail(2).unwrap().contains("\n204\n"));
        assert_eq!(r.raw_json(1).unwrap(), text(&s, "raw/000001.json"));
        let raw = r.raw(1).unwrap();
        assert_eq!((raw.seq, raw.status, raw.res_bytes, raw.method.as_str()), (1, 200, 3, "GET"));
        assert_eq!(r.response_body_path(1), s.dir().join("raw/000001.res"));
        assert_eq!(r.request_body_path(1), s.dir().join("raw/000001.req"));
        assert_eq!(r.detail(3).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(r.detail(99).unwrap_err().kind(), io::ErrorKind::NotFound);

        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(Session::open(tmp.path()).err().unwrap().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_exchange_names_its_connection_and_stream() {
        let (_tmp, s) = session(&[0, 120, 150]);
        let mut m = meta("GET", "https://example.com/", &[(":method", b"GET")]);
        m.proto = "HTTP/2.0".into();
        (m.conn, m.stream) = (Some(3), Some(5));
        let mut x = s.begin(m).unwrap();
        x.identity("nearest:chrome_149");
        x.response_head(200, vec![]);
        x.finish(Outcome::Complete).unwrap();

        let lines: Vec<String> = text(&s, "index.jsonl").lines().map(str::to_string).collect();
        assert_eq!(
            lines[0],
            "{\"seq\":1,\"t\":\"2026-11-29T10:00:00.000Z\",\"kind\":\"begin\",\"client\":\"127.0.0.1:50000\",\"host\":\"example.com\",\
             \"method\":\"GET\",\"url\":\"https://example.com/\",\"proto\":\"HTTP/2.0\",\"upstream\":\"profile:chrome_149\",\
             \"conn\":3,\"stream\":5,\"raw\":\"raw/000001.json\"}"
        );
        assert!(lines[1].contains("\"upstream\":\"profile:chrome_149\",\"conn\":3,\"stream\":5,\"file\":\"http/000001.txt\""), "{}", lines[1]);
        let raw = Session::open(s.dir()).unwrap().raw(1).unwrap();
        assert_eq!((raw.conn, raw.stream, raw.identity.as_deref()), (Some(3), Some(5), Some("nearest:chrome_149")));
        let txt = text(&s, "http/000001.txt");
        assert!(
            txt.starts_with(
                "#1  client 127.0.0.1:50000  host example.com  role proxy  upstream profile:chrome_149  HTTP/2.0\n\
                 10:00:00.000  →  10:00:00.150  (150 ms, headers after 120 ms)\n\
                 conn 3  stream 5  identity nearest:chrome_149  (tls/000003.txt)\n\n>>> REQUEST"
            ),
            "{txt}"
        );
        // HTTP/1: a connection and no stream.
        let mut m = meta("GET", "http://example.com/", &[]);
        m.conn = Some(4);
        s.begin(m).unwrap().finish(Outcome::Complete).unwrap();
        let line = text(&s, "index.jsonl").lines().last().unwrap().to_string();
        assert!(line.contains("\"conn\":4,\"file\"") && !line.contains("\"stream\""), "{line}");
        assert!(text(&s, "http/000002.txt").contains("\nconn 4  (tls/000004.txt)\n"));
    }

    #[test]
    fn timings_are_what_was_reached_and_null_for_the_rest() {
        let (_tmp, s) = session(&[0]);
        let pause = || std::thread::sleep(std::time::Duration::from_millis(15));
        let none = Timings::default();
        assert_eq!((none.blocked, none.dns, none.connect, none.tls, none.send, none.wait, none.receive), (None, None, None, None, None, None, None));

        // Every phase reached.
        let mut x = s.begin(meta("POST", "http://example.com/", &[])).unwrap();
        pause();
        x.upstream_called();
        pause();
        x.request_sent();
        pause();
        x.response_head(200, vec![]);
        pause();
        x.response_done();
        x.finish(Outcome::Complete).unwrap();
        let t = Session::open(s.dir()).unwrap().raw(1).unwrap().timings;
        for (name, phase) in [("blocked", t.blocked), ("send", t.send), ("wait", t.wait), ("receive", t.receive)] {
            let ms = phase.unwrap_or_else(|| panic!("{name} is null"));
            assert!((15.0..1000.0).contains(&ms), "{name}: {ms}");
        }
        // The upstream client does not tell these apart.
        assert_eq!((t.dns, t.connect, t.tls), (None, None, None));
        let txt = text(&s, "http/000001.txt");
        assert!(txt.contains("\ntimings: blocked ") && txt.contains(" ms, send ") && txt.contains(" ms, wait ") && txt.contains(" ms, receive "), "{txt}");

        // Failed before the site answered: the request was handed over, nothing came.
        let mut x = s.begin(meta("GET", "http://example.com/", &[])).unwrap();
        x.upstream_called();
        x.request_sent();
        x.finish(Outcome::Failed("upstream: connection refused".into())).unwrap();
        let t = Session::open(s.dir()).unwrap().raw(2).unwrap().timings;
        assert!(t.blocked.is_some() && t.send.is_some());
        assert_eq!((t.wait, t.receive), (None, None));

        // A response head that came before the request body was through: the wait is
        // counted from the call, and the sending took as long as it took.
        let mut x = s.begin(meta("POST", "http://example.com/", &[])).unwrap();
        x.upstream_called();
        pause();
        x.response_head(413, vec![]);
        pause();
        x.request_sent();
        x.finish(Outcome::Incomplete).unwrap();
        let t = Session::open(s.dir()).unwrap().raw(3).unwrap().timings;
        assert!(t.wait.unwrap() >= 15.0 && t.send.unwrap() >= 30.0, "{t:?}");
        assert_eq!(t.receive, None);

        // Never sent anywhere: nothing was reached, and the text has no line for it.
        s.begin(meta("GET", "http://example.com/", &[])).unwrap().finish(Outcome::Failed("refused".into())).unwrap();
        assert_eq!(Session::open(s.dir()).unwrap().raw(4).unwrap().timings, Timings::default());
        assert!(!text(&s, "http/000004.txt").contains("timings"));
    }

    #[test]
    fn a_stage_1_record_still_loads() {
        let stage1 = r#"{"seq":7,"start":"2026-11-29T10:00:00.000Z","headers_at":null,"end":"2026-11-29T10:00:00.150Z",
            "client":"127.0.0.1:50000","host":"example.com","method":"GET","url":"https://example.com/","proto":"HTTP/2.0",
            "upstream":"profile:chrome_149","req_headers":[["accept","*/*"]],"req_headers_normalised":true,"status":200,
            "res_headers":[],"res_headers_normalised":true,"req_bytes":0,"res_bytes":0,"outcome":"complete","error":null,"notes":[]}"#;
        let raw: RawExchange = serde_json::from_str(stage1).unwrap();
        assert_eq!((raw.conn, raw.stream, raw.identity), (None, None, None));
        assert_eq!(raw.timings, Timings::default());
        assert!(raw.req_headers_normalised);
    }

    #[test]
    fn a_tunnel_line_names_its_connection() {
        let (_tmp, s) = session(&[0]);
        s.tunnel(TunnelRecord { client: "c".into(), host: "h:443".into(), reason: "passthrough".into(), via: None, conn: Some(2), up_bytes: 1, down_bytes: 2, ms: 3 }).unwrap();
        assert!(text(&s, "index.jsonl").contains("\"reason\":\"passthrough\",\"conn\":2,\"up_bytes\":1"), "{}", text(&s, "index.jsonl"));
    }
}
