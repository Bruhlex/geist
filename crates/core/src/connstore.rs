//! The connection store: what is known about each client connection, beside the exchanges.
//!
//! - `raw/conn/NNNNNN.json` is the record: who connected to what and how, the ClientHello
//!   (every byte, and taken apart), what the proxy answered, what an HTTP/2 client told
//!   about itself, and which identity the site was shown. It is written whole (to a
//!   temporary name, then renamed) whenever it gains a fact.
//! - `raw/conn/NNNNNN.events.jsonl` is the log: the handshake's events and, for HTTP/2,
//!   every frame in and out and every change of a stream's state, one JSON object a line.
//!   Bodies are not in it: a DATA frame is its length, the bytes are in the exchange's file.
//!   A log that could not be written on stops there; the record then has
//!   `"events_incomplete": true`, and the text says the same.
//! - `tls/NNNNNN.txt` is the record as text, for people and agents.
//! - `index.jsonl` gets one line of kind `conn` per connection that sent a ClientHello, when
//!   its fingerprint is complete — and, where the client's process is being looked for
//!   ([`crate::process`]), when that is answered too, so that the line can name it. The
//!   line may therefore come after the first exchanges of its connection.
//!
//! A connection that begins while recording is off ([`Session::set_recording`]) has a
//! record in memory only — what it holds of the client (the ClientHello, the HTTP/2
//! opening) is what the upstream identity is made from, recording or not — and none of the
//! above: no number, no file, no line, to its end.
//!
//! A connection that is recorded and lives through a time when recording is off (an HTTP/2
//! connection is kept for minutes) logs no frame and no stream state of that time: they
//! are those of exchanges that are not recorded, header fields and all. The log then has a
//! hole, and says so where it goes on (or where the connection ends):
//! `{"t":"…","kind":"gap","events":N,"why":"recording was off"}`.
//!
//! None of this may cost a client anything: no call here fails, and a file that cannot be
//! written is complained about once (as the session does for exchanges) and then left alone.
//!
//! **A QUIC connection** ([`crate::quic`]) has a record of the same shape and two facts more:
//! `"transport":"quic"` (a record without it is of TCP) and
//! `"quic":{"version":"0x00000001","dcid":"…","scid":"…","transport_parameters":[[id,"hex"],…],"retry":false}`
//! (the connection IDs and parameters of the client's first Initial, in hex). Its
//! `client_hello` is the ClientHello put together from the Initial's CRYPTO frames, the
//! handshake message byte for byte as for TCP; `ja4` and `ja4_r` are those of QUIC (`q…`),
//! and `record_version` is `null`: QUIC carries the hello in no TLS record. Its log has,
//! beside the handshake's events, one line per packet in and out for the first 64 each way
//! — `{"t":"…","kind":"quic","dir":"in"|"out","packet":"initial"|"0rtt"|"handshake"|"retry"|"version_negotiation"|"1rtt","length":N}`,
//! a datagram's coalesced packets one line each — and, at the connection's end, for a
//! direction that had more, `{"t":"…","kind":"quic","dir":"in","packets":N,"length":N}`:
//! how many more there were and their bytes.
//!
//! **Events reach the disk with the call that reports them.** Each call writes its lines
//! with one `write` to the file, no buffer of our own in between: a reader (and a kill)
//! finds every event that was reported. The HTTP/2 server reports a round of frames
//! together ([`FrameLog::frames`]), so a busy connection costs one `write` per round of
//! reading and writing, not one per frame.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use geist_fingerprint::{ClientHello, H2Priority, Hello};

use crate::h2srv::{ClientH2, Detail, Dir, FrameEvent, FrameLog, Priority};
use crate::http1::Header;
use crate::process::Process;
use crate::render;
use crate::session::{Session, json_error, private_file};

/// Where the records and their event logs are, in a session directory.
pub(crate) const CONN_DIR: &str = "raw/conn";
/// Where the readable renderings are.
pub(crate) const TEXT_DIR: &str = "tls";

/// What a client showed of itself: the raw material for an upstream identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientFacts {
    pub hello: ClientHello,
    /// `None` on an HTTP/1 connection, and on an HTTP/2 one before its first request.
    pub h2: Option<ClientH2>,
}

/// What the proxy answered the handshake with.
#[derive(Default)]
struct Server {
    version: Option<u16>,
    cipher_suite: Option<u16>,
    alpn: Option<String>,
    certificate_der: Vec<Vec<u8>>,
}

struct Identity {
    kind: String,
    profile: Option<String>,
    why: String,
}

struct State {
    end: Option<OffsetDateTime>,
    intercepted: bool,
    alpn: Option<String>,
    /// The hello's JSON, made once.
    hello: Option<Value>,
    server: Option<Server>,
    identity: Option<Identity>,
    facts: Option<Arc<ClientFacts>>,
    /// HTTP/2: the id of the client's first stream, which is part of what it is mirrored by.
    first_stream: Option<u32>,
    /// Why the handshake with the client did not come about, when it did not.
    failed: Option<String>,
    /// A QUIC connection's `quic` object; `None` for TCP.
    quic: Option<Value>,
    /// The `conn` line is in the index.
    indexed: bool,
    /// The program the client is, once that is known.
    process: Option<Process>,
    /// The process is being looked for: the `conn` line waits for the answer.
    process_awaited: bool,
    /// The `conn` line is due and waits for that answer.
    index_due: bool,
}

/// The event log's file. Apart from the facts and behind a lock of its own: a frame that
/// is reported never waits for the record to be written anew.
#[derive(Default)]
struct Log {
    file: Option<File>,
    /// Frames and state changes that passed while recording was off, since the last line
    /// that said so.
    unlogged: u64,
    /// A write failed: the log is a prefix of the events and stays one. The record says so
    /// (`events_incomplete`) from its next writing on, at the latest when the connection ends.
    broken: bool,
}

/// One client connection's record. Shared by everything that serves the connection.
pub(crate) struct ConnRecord {
    session: Arc<Session>,
    /// `0` for a record that is kept in memory only.
    id: u64,
    /// False when the connection began while recording was off: nothing of it is written.
    recorded: bool,
    start: OffsetDateTime,
    client: String,
    /// `host:port` the client asked a tunnel for; empty on the proxy port, where each
    /// request names its own.
    target: String,
    via: String,
    /// The WireGuard peer the client is, by name; `via` is then `wireguard`.
    peer: Option<String>,
    /// The name that peer asked the proxy's DNS for and was told the target's address
    /// for: what the connection is called in the index when its hello names no site.
    asked: Option<String>,
    state: Mutex<State>,
    /// Taken after `state` where both are, never before it.
    log: Mutex<Log>,
}

/// Ends the record when the connection's task ends, however it ends.
pub(crate) struct Closing(Arc<ConnRecord>);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.closed();
    }
}

impl Session {
    /// Begins the record of a client connection and gives it its number. `target` is the
    /// `host:port` of the tunnel (empty for requests on the proxy port), `via` how the
    /// client came: `connect`, `socks5` or `plain`.
    ///
    /// While recording is off the record that comes back is kept in memory only
    /// ([`ConnRecord::number`] is `None`): it has no number and writes nothing.
    #[cfg(test)]
    pub(crate) fn connection(self: &Arc<Self>, client: &str, target: &str, via: &str) -> Arc<ConnRecord> {
        self.connection_from(client, target, via, None, None)
    }

    /// [`Session::connection`] for a client that is a WireGuard peer: `peer` is its name.
    /// Its record and its `conn` line then say who it is,
    /// `"via": {"kind":"wireguard","peer":"iPhone"}`, where other connections' records say
    /// how the client came as a word (and their `conn` lines say nothing of it). `asked`
    /// is the name the peer asked the proxy's DNS for and was told the target's address
    /// for: the `host` of its `conn` line when the ClientHello names none.
    pub(crate) fn connection_from(self: &Arc<Self>, client: &str, target: &str, via: &str, peer: Option<&str>, asked: Option<&str>) -> Arc<ConnRecord> {
        let recorded = self.recording();
        let record = Arc::new(ConnRecord {
            session: self.clone(),
            // A number is taken only by what is recorded.
            id: if recorded { self.next_conn.fetch_add(1, Ordering::Relaxed) } else { 0 },
            recorded,
            start: self.now(),
            client: client.to_string(),
            target: target.to_string(),
            via: via.to_string(),
            peer: peer.map(str::to_string),
            asked: asked.map(str::to_string),
            state: Mutex::new(State {
                end: None,
                // Requests on the proxy port are read by definition; a tunnel is read once
                // it is known to carry something that can be.
                intercepted: via == "plain",
                alpn: None,
                hello: None,
                server: None,
                identity: None,
                facts: None,
                first_stream: None,
                failed: None,
                quic: None,
                indexed: false,
                process: None,
                process_awaited: false,
                index_due: false,
            }),
            log: Mutex::default(),
        });
        record.write(&record.lock());
        record
    }
}

fn process_json(process: Option<&Process>) -> Value {
    process.map_or(Value::Null, |p| json!({"pid": p.pid, "name": p.name, "path": p.path}))
}

fn priority_json(p: &Priority) -> Value {
    json!({"exclusive": p.exclusive, "depends_on": p.depends_on, "weight": p.weight})
}

/// Header fields as an ordered list of pairs; a value that is not UTF-8 as `{"base64": …}`
/// (as in `raw/NNNNNN.json`).
fn headers_json(fields: &[Header]) -> Value {
    fields
        .iter()
        .map(|h| match std::str::from_utf8(&h.value) {
            Ok(text) => json!([h.name, text]),
            Err(_) => json!([h.name, {"base64": BASE64.encode(&h.value)}]),
        })
        .collect()
}

/// A frame type as RFC 9113 names it.
fn type_name(kind: u8) -> &'static str {
    match kind {
        0 => "DATA",
        1 => "HEADERS",
        2 => "PRIORITY",
        3 => "RST_STREAM",
        4 => "SETTINGS",
        5 => "PUSH_PROMISE",
        6 => "PING",
        7 => "GOAWAY",
        8 => "WINDOW_UPDATE",
        9 => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

/// The flags of a frame by name, lowest bit first; a bit its type gives no meaning as hex.
fn flag_names(kind: u8, flags: u8) -> Vec<String> {
    let known: &[(u8, &str)] = match kind {
        0 => &[(0x1, "END_STREAM"), (0x8, "PADDED")],
        1 => &[(0x1, "END_STREAM"), (0x4, "END_HEADERS"), (0x8, "PADDED"), (0x20, "PRIORITY")],
        4 | 6 => &[(0x1, "ACK")],
        5 => &[(0x4, "END_HEADERS"), (0x8, "PADDED")],
        9 => &[(0x4, "END_HEADERS")],
        _ => &[],
    };
    let mut names: Vec<String> = known.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, name)| name.to_string()).collect();
    let rest = known.iter().fold(flags, |rest, (bit, _)| rest & !bit);
    if rest != 0 {
        names.push(format!("0x{rest:02x}"));
    }
    names
}

fn akamai(h2: &ClientH2) -> String {
    let priorities: Vec<H2Priority> = h2
        .priorities
        .iter()
        .map(|(stream, p)| H2Priority { stream: *stream, exclusive: p.exclusive, depends_on: p.depends_on, weight: p.weight })
        .collect();
    let pseudo: Vec<&str> = h2.pseudo_order.iter().map(String::as_str).collect();
    geist_fingerprint::akamai(&h2.settings, h2.window_update, &priorities, &pseudo)
}

fn h2_json(h2: &ClientH2) -> Value {
    let priorities: Vec<Value> = h2
        .priorities
        .iter()
        .map(|(stream, p)| json!({"stream": stream, "exclusive": p.exclusive, "depends_on": p.depends_on, "weight": p.weight}))
        .collect();
    json!({
        "settings": h2.settings.iter().map(|(id, value)| json!([id, value])).collect::<Vec<_>>(),
        "window_update": h2.window_update,
        "priorities": priorities,
        "headers_priority": h2.headers_priority.as_ref().map(priority_json),
        "pseudo_order": h2.pseudo_order,
        "fingerprint": akamai(h2),
    })
}

impl ConnRecord {
    /// The connection's number in its session, from 1: what an exchange or a tunnel on it
    /// names it by. `None` for a connection that is not recorded: there is nothing to name.
    pub fn number(&self) -> Option<u64> {
        self.recorded.then_some(self.id)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn name(&self, dir: &str, ext: &str) -> String {
        format!("{dir}/{:06}.{ext}", self.id)
    }

    /// The time as the session tells it, in the session's time zone.
    fn stamp(&self, at: OffsetDateTime) -> String {
        render::index_time(at.to_offset(self.start.offset()))
    }

    /// How the client came: a word (`connect`, `socks5`, `plain`), or for a WireGuard
    /// peer the word and who.
    fn via_json(&self) -> Value {
        match &self.peer {
            Some(peer) => json!({"kind": self.via, "peer": peer}),
            None => self.via.as_str().into(),
        }
    }

    /// `raw/conn/NNNNNN.json` as it stands.
    fn record(&self, st: &State) -> Value {
        let server = st.server.as_ref().map(|s| {
            json!({
                "version": s.version,
                "cipher_suite": s.cipher_suite,
                "alpn": s.alpn,
                "certificate_der": s.certificate_der.iter().map(|der| BASE64.encode(der)).collect::<Vec<_>>(),
            })
        });
        let identity = st.identity.as_ref().map(|i| json!({"kind": i.kind, "profile": i.profile, "why": i.why}));
        let mut record = json!({
            "conn": self.id,
            "start": render::index_time(self.start),
            "end": st.end.map(render::index_time),
            "client": self.client,
            "process": process_json(st.process.as_ref()),
            "target": (!self.target.is_empty()).then_some(&self.target),
            "via": self.via_json(),
            "intercepted": st.intercepted,
            "alpn": st.alpn,
            "client_hello": st.hello,
            "server": server,
            "h2": st.facts.as_ref().and_then(|facts| facts.h2.as_ref()).map(h2_json),
            "identity": identity,
        });
        // Kept so that the client's HTTP/2 opening can be made anew from the record alone
        // (a repeat after the connection is gone): absent on HTTP/1 and before a request.
        if let Some(stream) = st.first_stream {
            record["h2_first_stream"] = stream.into();
        }
        if let Some(quic) = &st.quic {
            record["transport"] = "quic".into();
            record["quic"] = quic.clone();
        }
        // Two facts that are there only when something went wrong.
        if let Some(why) = &st.failed {
            record["handshake_failed"] = why.as_str().into();
        }
        if self.log.lock().unwrap_or_else(|e| e.into_inner()).broken {
            record["events_incomplete"] = true.into();
        }
        record
    }

    /// Has stderr told, once per session, and never more than that.
    fn failed(&self, file: &str, e: &io::Error) {
        self.session.complain(&format!("{file}: {e}"));
    }

    /// Writes the record and its text anew, each whole or not at all (to a temporary name,
    /// then renamed): a reader, or a kill, never meets half of one. `st` is held while this
    /// runs, so the last write is the latest state.
    fn write(&self, st: &State) {
        if !self.recorded {
            return;
        }
        let record = self.record(st);
        let dir = self.session.dir();
        let whole = |name: &str, content: &[u8]| {
            let tmp = dir.join(format!("{name}.tmp"));
            let written = private_file(&tmp).and_then(|mut f| f.write_all(content)).and_then(|()| fs::rename(&tmp, dir.join(name)));
            match written {
                Ok(()) => self.session.wrote(name),
                Err(e) => self.failed(name, &e),
            }
        };
        match serde_json::to_vec_pretty(&record).map_err(json_error) {
            Ok(mut json) => {
                json.push(b'\n');
                whole(&self.name(CONN_DIR, "json"), &json);
            }
            Err(e) => self.failed(&self.name(CONN_DIR, "json"), &e),
        }
        whole(&self.name(TEXT_DIR, "txt"), render::connection_text(&record).as_bytes());
    }

    /// Appends lines to the event log with one write.
    fn append(&self, lines: &[u8]) {
        if !self.recorded {
            return;
        }
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        if log.broken || lines.is_empty() {
            return;
        }
        let name = self.name(CONN_DIR, "events.jsonl");
        let written = (|| {
            let file = match &mut log.file {
                Some(file) => file,
                none => none.insert(OpenOptions::new().append(true).create(true).mode(0o600).open(self.session.dir().join(&name))?),
            };
            file.write_all(lines)
        })();
        if written.is_ok() {
            self.session.wrote(&name);
        }
        if let Err(e) = written {
            // Nothing more is written: a log with a hole in it would pass for the whole.
            log.broken = true;
            log.file = None;
            self.failed(&name, &e);
        }
    }

    /// Frames and stream states as their lines (`events` of them): logged, unless recording
    /// is off at this moment — then they are counted, and the log says how many it does not
    /// have before its next line.
    fn append_frames(&self, lines: &[u8], events: u64) {
        if !self.recorded || events == 0 {
            return;
        }
        if !self.session.recording() {
            self.log.lock().unwrap_or_else(|e| e.into_inner()).unlogged += events;
            return;
        }
        self.append_gap();
        self.append(lines);
    }

    /// Says in the log that it has a hole, when it has one that is not yet told of.
    fn append_gap(&self) {
        let missed = std::mem::take(&mut self.log.lock().unwrap_or_else(|e| e.into_inner()).unlogged);
        if missed > 0 {
            let mut line = json!({"t": self.stamp(self.session.now()), "kind": "gap", "events": missed, "why": "recording was off"}).to_string();
            line.push('\n');
            self.append(line.as_bytes());
        }
    }

    /// One event of the handshake.
    fn tls_event(&self, event: &str, fields: Value) {
        let mut line = Map::new();
        line.insert("t".into(), self.stamp(self.session.now()).into());
        line.insert("kind".into(), "tls".into());
        line.insert("event".into(), event.into());
        if let Value::Object(fields) = fields {
            line.extend(fields);
        }
        let mut text = Value::Object(line).to_string();
        text.push('\n');
        self.append(text.as_bytes());
    }

    /// The `conn` line of the index, once. While the client's process is being looked for
    /// the line is only due: it is written when the answer is there ([`Self::process`],
    /// [`Self::process_unknown`]), or when the record is let go of without one.
    fn index(&self, st: &mut State) {
        if !self.recorded {
            return;
        }
        let Some(facts) = st.facts.as_ref().filter(|_| !st.indexed) else { return };
        if st.process_awaited {
            st.index_due = true;
            return;
        }
        st.indexed = true;
        // The site is the name the client asked for, where it gave one.
        // The site the hello names; without one, the name the device asked DNS for; without
        // that, the target as it was asked for.
        let host = facts
            .hello
            .sni()
            .or_else(|| self.asked.clone())
            .unwrap_or_else(|| crate::listener::split_host_port(&self.target).map_or_else(|| self.target.clone(), |(host, _)| host));
        let identity = st.identity.as_ref().map(|i| match &i.profile {
            Some(profile) if i.kind != "mirrored" && i.kind != "plain" => format!("{}:{profile}", i.kind),
            _ => i.kind.clone(),
        });
        let transport = if st.quic.is_some() { geist_fingerprint::Transport::Quic } else { geist_fingerprint::Transport::Tcp };
        let mut line = json!({
            "kind": "conn",
            "conn": self.id,
            "client": self.client,
            "process": process_json(st.process.as_ref()),
            "host": host,
            "ja3": facts.hello.ja3().hash,
            "ja4": facts.hello.ja4_with(transport).ja4,
            "h2": facts.h2.as_ref().map(akamai),
            "identity": identity,
            "file": self.name(TEXT_DIR, "txt"),
        });
        // A peer's line says how its client came, and so does a line of the browser the proxy
        // launched (`browser`: TLS on the proxy port without CONNECT; `h3`: its QUIC at the
        // `--h3` listener): the window files them under the device, or the browser. The
        // others are as they were.
        if self.peer.is_some() || matches!(self.via.as_str(), "browser" | "h3") {
            line["via"] = self.via_json();
        }
        if st.quic.is_some() {
            line["transport"] = "quic".into();
        }
        // A failure is the session's to complain about.
        let _ = self.session.append(&line, false);
    }

    /// The client's process is being looked for: one of [`Self::process`] and
    /// [`Self::process_unknown`] follows. Said right after the record began, before anything
    /// else is put on it.
    pub fn process_awaited(&self) {
        self.lock().process_awaited = true;
    }

    /// The program the client is. It may come after the connection has ended: the record
    /// and its text are written anew all the same.
    pub fn process(&self, p: &Process) {
        let mut st = self.lock();
        let st = &mut *st;
        st.process = Some(p.clone());
        self.process_answered(st);
        self.write(st);
    }

    /// Nobody was found to be the client: it has gone, or is another user's.
    pub fn process_unknown(&self) {
        self.process_answered(&mut self.lock());
    }

    fn process_answered(&self, st: &mut State) {
        st.process_awaited = false;
        if std::mem::take(&mut st.index_due) {
            self.index(st);
        }
    }

    /// The ClientHello the client began with, whether or not the tunnel is then read.
    pub fn client_hello(&self, hello: &ClientHello) {
        let mut st = self.lock();
        let st = &mut *st;
        st.hello = Some(hello.to_json());
        st.facts = Some(Arc::new(ClientFacts { hello: hello.clone(), h2: None }));
        let (ja3, ja4) = (hello.ja3(), hello.ja4());
        self.tls_event(
            "client_hello",
            json!({
                "dir": "in",
                "legacy_version": hello.legacy_version,
                "supported_versions": hello.supported_versions(),
                "cipher_suites": hello.cipher_suites,
                "extensions": hello.extensions.iter().map(|e| e.id).collect::<Vec<_>>(),
                "sni": hello.sni(),
                "alpn": hello.alpn(),
                "ja3": ja3.hash,
                "ja4": ja4.ja4,
            }),
        );
        self.write(st);
    }

    /// The ClientHello of a QUIC connection, put together from its first Initial packets, and
    /// the connection's `quic` object (see the module): the record is a QUIC one from here
    /// on. Whether or not the connection is then read.
    pub fn quic_hello(&self, hello: &ClientHello, quic: Value) {
        let mut st = self.lock();
        let st = &mut *st;
        let ja4 = hello.ja4_with(geist_fingerprint::Transport::Quic);
        let mut json = hello.to_json();
        json["ja4"] = ja4.ja4.clone().into();
        json["ja4_r"] = ja4.ja4_r.clone().into();
        json["record_version"] = Value::Null;
        st.hello = Some(json);
        st.quic = Some(quic);
        st.facts = Some(Arc::new(ClientFacts { hello: hello.clone(), h2: None }));
        self.tls_event(
            "client_hello",
            json!({
                "dir": "in",
                "legacy_version": hello.legacy_version,
                "supported_versions": hello.supported_versions(),
                "cipher_suites": hello.cipher_suites,
                "extensions": hello.extensions.iter().map(|e| e.id).collect::<Vec<_>>(),
                "sni": hello.sni(),
                "alpn": hello.alpn(),
                "ja3": hello.ja3().hash,
                "ja4": ja4.ja4,
            }),
        );
        self.write(st);
    }

    /// The QUIC connection's address was checked with a Retry before it was answered.
    pub fn quic_retry(&self) {
        let mut st = self.lock();
        if let Some(quic) = st.quic.as_mut() {
            quic["retry"] = true.into();
        }
        self.write(&st);
    }

    /// Packet lines of a QUIC connection (`events` of them), as [`FrameLog`] has frames.
    pub fn quic_packets(&self, lines: &[u8], events: u64) {
        self.append_frames(lines, events);
    }

    /// A QUIC connection's first request has come: what the client is is all known, and the
    /// identity decided. The `conn` line goes into the index (once).
    pub fn described(&self) {
        let mut st = self.lock();
        self.index(&mut st);
    }

    /// Whether the connection is read (TLS terminated, or plain HTTP served) or passed
    /// through. A tunnel is not, until this says so or [`ConnRecord::handshake_done`] does.
    pub fn intercepted(&self, yes: bool) {
        let mut st = self.lock();
        if st.intercepted != yes {
            st.intercepted = yes;
            self.write(&st);
        }
    }

    /// What the proxy wrote first: the ServerHello is parsed out of it. (A HelloRetryRequest
    /// is a ServerHello too, and names the version and cipher suite the handshake then has.)
    pub fn server_flight(&self, bytes: &[u8]) {
        let Hello::Complete(hello) = geist_fingerprint::server_hello(bytes) else { return };
        let mut st = self.lock();
        let st = &mut *st;
        let server = st.server.get_or_insert_with(Server::default);
        server.version = Some(hello.version());
        server.cipher_suite = Some(hello.cipher_suite);
        let mut fields = json!({
            "dir": "out",
            "version": hello.version(),
            "cipher_suite": hello.cipher_suite,
            "extensions": hello.extensions.iter().map(|e| e.id).collect::<Vec<_>>(),
        });
        if hello.is_retry_request() {
            fields["retry_request"] = true.into();
        }
        self.tls_event("server_hello", fields);
        self.write(st);
    }

    /// The handshake with the client is through: the protocol agreed on and the leaf
    /// certificate the proxy showed. On HTTP/1 the fingerprint is complete with this.
    #[cfg(test)]
    pub fn handshake_done(&self, alpn: Option<&str>, leaf_der: &[u8]) {
        self.handshake_done_chain(alpn, &[leaf_der], None);
    }

    /// [`Self::handshake_done`] with the whole chain the proxy sent (the leaf first), and,
    /// where no ServerHello of the proxy's was read (QUIC), the TLS version agreed on. On
    /// HTTP/1 the fingerprint is complete with this; on HTTP/2 and HTTP/3 it is with the
    /// first request.
    pub fn handshake_done_chain(&self, alpn: Option<&str>, chain: &[&[u8]], version: Option<u16>) {
        let mut st = self.lock();
        let st = &mut *st;
        st.intercepted = true;
        st.alpn = alpn.map(str::to_string);
        let server = st.server.get_or_insert_with(Server::default);
        server.alpn = alpn.map(str::to_string);
        server.certificate_der = chain.iter().map(|der| der.to_vec()).collect();
        if version.is_some() {
            server.version = version;
        }
        let (version, cipher_suite) = (server.version, server.cipher_suite);
        // One moment for both: they are one flight.
        let mut lines = Vec::new();
        let t = self.stamp(self.session.now());
        let leaf_bytes = chain.first().map_or(0, |leaf| leaf.len());
        for line in [
            json!({"t": t, "kind": "tls", "event": "certificate", "dir": "out", "count": chain.len(), "leaf_bytes": leaf_bytes}),
            json!({"t": t, "kind": "tls", "event": "finished", "version": version, "cipher_suite": cipher_suite, "alpn": alpn}),
        ] {
            lines.extend_from_slice(line.to_string().as_bytes());
            lines.push(b'\n');
        }
        self.append(&lines);
        if alpn != Some("h2") && alpn != Some("h3") {
            self.index(st);
        }
        self.write(st);
    }

    /// A TLS alert: `dir` is `in` for one the client sent, `out` for one of the proxy's.
    pub fn alert(&self, dir: &str, description: &str) {
        self.tls_event("alert", json!({"dir": dir, "description": description}));
    }

    /// The handshake with the client did not come about: an event, and a fact of the record
    /// (the first reason stays).
    pub fn handshake_failed(&self, why: &str) {
        let mut st = self.lock();
        self.tls_event("failed", json!({"why": why}));
        if st.failed.is_none() {
            st.failed = Some(why.to_string());
            self.write(&st);
        }
    }

    /// What an HTTP/2 client told about itself up to its first request. Completes the
    /// fingerprint: the index line is written. Only the first call counts.
    pub fn h2(&self, client: &ClientH2) {
        let mut st = self.lock();
        let st = &mut *st;
        let Some(facts) = st.facts.as_ref().filter(|facts| facts.h2.is_none()) else { return };
        st.facts = Some(Arc::new(ClientFacts { hello: facts.hello.clone(), h2: Some(client.clone()) }));
        self.index(st);
        self.write(st);
    }

    /// The id of the HTTP/2 client's first stream. Said before [`ConnRecord::h2`], which
    /// writes it out with the rest.
    pub fn first_stream(&self, id: u32) {
        self.lock().first_stream.get_or_insert(id);
    }

    /// Which identity the site is shown for this connection: `mirrored`, `nearest`,
    /// `profile` or `plain`; the profile where there is one; and why it is not the mirror.
    pub fn identity(&self, kind: &str, profile: Option<&str>, why: &str) {
        let mut st = self.lock();
        st.identity = Some(Identity { kind: kind.to_string(), profile: profile.map(str::to_string), why: why.to_string() });
        self.write(&st);
    }

    /// The ClientHello and, on HTTP/2 from the first request on, what the client told there.
    /// `None` for a connection without a ClientHello.
    pub fn client_facts(&self) -> Option<Arc<ClientFacts>> {
        self.lock().facts.clone()
    }

    /// The connection has ended. A connection whose fingerprint never became complete (an
    /// HTTP/2 one without a request, a tunnel that was not read, a handshake that failed)
    /// gets its index line now. Only the first call counts.
    pub fn closed(&self) {
        let mut st = self.lock();
        let st = &mut *st;
        if st.end.is_some() {
            return;
        }
        st.end = Some(self.session.now());
        // A log that ends inside a hole says so as its last line.
        self.append_gap();
        self.index(st);
        self.write(st);
    }

    /// A guard that calls [`ConnRecord::closed`] when it is dropped: a task that is ended
    /// from outside (the proxy is stopped) ends its record all the same.
    pub fn closing(self: &Arc<Self>) -> Closing {
        Closing(self.clone())
    }

    /// One frame or state change as its line in the event log.
    fn frame_line(&self, ev: &FrameEvent, out: &mut Vec<u8>) {
        let mut line = Map::new();
        line.insert("t".into(), self.stamp(ev.at).into());
        line.insert("kind".into(), "h2".into());
        if let Detail::State(state) = &ev.detail {
            line.insert("stream".into(), ev.stream.into());
            line.insert("state".into(), (*state).into());
        } else {
            line.insert("dir".into(), match ev.dir { Dir::In => "in", Dir::Out => "out" }.into());
            line.insert("stream".into(), ev.stream.into());
            line.insert("type".into(), type_name(ev.kind).into());
            line.insert("flags".into(), flag_names(ev.kind, ev.flags).into());
            line.insert("length".into(), ev.length.into());
            let mut put = |key: &str, value: Value| {
                line.insert(key.into(), value);
            };
            match &ev.detail {
                Detail::Headers { fields, priority, .. } => {
                    put("headers", headers_json(fields));
                    put("priority", priority.as_ref().map(priority_json).into());
                }
                Detail::Data { end_stream } => put("end_stream", (*end_stream).into()),
                Detail::Settings { ack, values } => {
                    put("settings", values.iter().map(|(id, value)| json!([id, value])).collect());
                    put("ack", (*ack).into());
                }
                Detail::WindowUpdate { increment } => put("increment", (*increment).into()),
                Detail::RstStream { code } => put("error_code", (*code).into()),
                Detail::Priority(priority) => put("priority", priority_json(priority)),
                Detail::Ping { ack, opaque } => {
                    put("opaque", opaque.iter().map(|b| format!("{b:02x}")).collect::<String>().into());
                    put("ack", (*ack).into());
                }
                Detail::GoAway { last_stream, code, debug } => {
                    put("last_stream", (*last_stream).into());
                    put("error_code", (*code).into());
                    if !debug.is_empty() {
                        put("debug", String::from_utf8_lossy(debug).into_owned().into());
                    }
                }
                Detail::Unknown => put("type_id", ev.kind.into()),
                Detail::Continuation | Detail::PushPromise | Detail::State(_) => {}
            }
        }
        out.extend_from_slice(Value::Object(line).to_string().as_bytes());
        out.push(b'\n');
    }
}

impl Drop for ConnRecord {
    /// A `conn` line that waited for an answer that never came (the proxy was stopped
    /// while the process was looked for) is written now, without one.
    fn drop(&mut self) {
        let mut st = self.lock();
        if st.index_due {
            self.process_answered(&mut st);
        }
    }
}

impl FrameLog for ConnRecord {
    fn frame(&self, ev: FrameEvent) {
        let mut line = Vec::new();
        self.frame_line(&ev, &mut line);
        self.append_frames(&line, 1);
    }

    fn frames(&self, evs: &mut Vec<FrameEvent>) {
        let mut lines = Vec::new();
        let events = evs.len() as u64;
        for ev in evs.drain(..) {
            self.frame_line(&ev, &mut lines);
        }
        self.append_frames(&lines, events);
    }
}

/// What a client showed of itself, made anew from its connection's record
/// (`raw/conn/NNNNNN.json`, parsed): the ClientHello from its bytes, the HTTP/2 opening from
/// its numbers, and the id of the first stream. For a request the proxy makes in that
/// client's name when the connection itself is long gone. `Err` says what the record lacks.
pub(crate) fn facts_from_record(record: &Value) -> Result<(ClientFacts, Option<u32>), String> {
    let hello = &record["client_hello"];
    if hello.is_null() {
        return Err("it holds no ClientHello (the connection was not TLS)".into());
    }
    let raw = hello["raw"].as_str().and_then(|raw| BASE64.decode(raw).ok()).ok_or("its ClientHello has no bytes that can be read")?;
    // Sessions recorded before the record's version was kept cannot say what it was, and a
    // guess would be compared with the rehearsal as if the client had sent it. A QUIC hello
    // came in no record: it is read as the QUIC side reads it (and is never mirrored).
    let record_version = match (&record["transport"], &hello["record_version"]) {
        (Value::String(transport), Value::Null) if transport == "quic" => 0x0303,
        (_, version) => version.as_u64().and_then(|v| u16::try_from(v).ok()).ok_or("it does not say which version the ClientHello's record had")?,
    };
    let hello = ClientHello::from_recorded(&raw, record_version).ok_or("the bytes it holds are not a ClientHello")?;
    let h2 = &record["h2"];
    if h2.is_null() {
        return Ok((ClientFacts { hello, h2: None }, None));
    }
    let number = |value: &Value, what: &str| value.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or(format!("its HTTP/2 {what} cannot be read"));
    let priority = |value: &Value| -> Result<Priority, String> {
        Ok(Priority {
            exclusive: value["exclusive"].as_bool().ok_or("an HTTP/2 priority in it cannot be read")?,
            depends_on: number(&value["depends_on"], "priority")?,
            weight: number(&value["weight"], "priority")? as u16,
        })
    };
    let list = |value: &Value, what: &str| value.as_array().cloned().ok_or(format!("its HTTP/2 {what} cannot be read"));
    let mut client = ClientH2::default();
    for pair in list(&h2["settings"], "settings")? {
        client.settings.push((number(&pair[0], "settings")? as u16, number(&pair[1], "settings")?));
    }
    client.window_update = match &h2["window_update"] {
        Value::Null => None,
        increment => Some(number(increment, "window update")?),
    };
    for entry in list(&h2["priorities"], "priorities")? {
        client.priorities.push((number(&entry["stream"], "priority")?, priority(&entry)?));
    }
    client.headers_priority = match &h2["headers_priority"] {
        Value::Null => None,
        value => Some(priority(value)?),
    };
    for name in list(&h2["pseudo_order"], "pseudo-header order")? {
        client.pseudo_order.push(name.as_str().ok_or("its HTTP/2 pseudo-header order cannot be read")?.to_string());
    }
    let first_stream = record["h2_first_stream"].as_u64().and_then(|id| u32::try_from(id).ok());
    Ok((ClientFacts { hello, h2: Some(client) }, first_stream))
}

#[cfg(test)]
#[path = "connstore_tests.rs"]
mod tests;
