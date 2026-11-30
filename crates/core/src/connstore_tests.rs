use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use serde_json::json;
use time::macros::datetime;
use geist_fingerprint::{Hello, client_hello};

use super::*;
use crate::h2srv::{Detail, Dir, FrameEvent, Priority};
use crate::http1::Header;
use crate::session::{Clock, Session};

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

fn len16(n: usize) -> [u8; 2] {
    [(n >> 8) as u8, n as u8]
}

/// A ClientHello in one record: TLS 1.2, two cipher suites, SNI example.com, ALPN h2.
fn hello_bytes() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend([7u8; 32]);
    body.push(0);
    body.extend([0, 4, 0x13, 0x01, 0xc0, 0x2f]);
    body.extend([1, 0]);
    let sni = b"example.com";
    let mut exts = vec![0, 0];
    exts.extend(len16(sni.len() + 5));
    exts.extend(len16(sni.len() + 3));
    exts.push(0);
    exts.extend(len16(sni.len()));
    exts.extend(sni);
    exts.extend([0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
    body.extend(len16(exts.len()));
    body.extend(exts);
    let mut msg = vec![1, 0];
    msg.extend(len16(body.len()));
    msg.extend(body);
    let mut record = vec![0x16, 3, 1];
    record.extend(len16(msg.len()));
    record.extend(msg);
    record
}

fn hello() -> geist_fingerprint::ClientHello {
    match client_hello(&hello_bytes()) {
        Hello::Complete(hello) => hello,
        other => panic!("{other:?}"),
    }
}

/// A TLS 1.3 ServerHello choosing 0x1301, in one record, with the start of what follows it.
fn server_flight() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend([9u8; 32]);
    body.push(0);
    body.extend([0x13, 0x01, 0]);
    body.extend([0, 6, 0, 43, 0, 2, 3, 4]);
    let mut msg = vec![2, 0];
    msg.extend(len16(body.len()));
    msg.extend(body);
    let mut record = vec![0x16, 3, 3];
    record.extend(len16(msg.len()));
    record.extend(msg);
    record.extend([0x14, 3, 3, 0, 1, 1]);
    record
}

fn at(ms: i64) -> time::OffsetDateTime {
    datetime!(2026-11-29 10:00:00 UTC) + time::Duration::milliseconds(ms)
}

fn frame(ms: i64, dir: Dir, stream: u32, kind: u8, flags: u8, length: u32, detail: Detail) -> FrameEvent {
    FrameEvent { at: at(ms), dir, stream, kind, flags, length, detail }
}

fn chrome_h2() -> ClientH2 {
    ClientH2 {
        settings: vec![(1, 65536), (2, 0), (4, 6291456), (6, 262144)],
        window_update: Some(15663105),
        priorities: vec![(3, Priority { exclusive: false, depends_on: 0, weight: 201 })],
        headers_priority: Some(Priority { exclusive: true, depends_on: 0, weight: 256 }),
        pseudo_order: [":method", ":authority", ":scheme", ":path"].map(String::from).to_vec(),
    }
}

fn read(s: &Session, name: &str) -> String {
    std::fs::read_to_string(s.dir().join(name)).unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn conn_lines(s: &Session) -> Vec<String> {
    read(s, "index.jsonl").lines().filter(|l| l.contains("\"kind\":\"conn\"")).map(str::to_string).collect()
}

#[test]
fn an_http2_connection_has_its_three_files_with_exactly_this_content() {
    let (_tmp, s) = session(&[0, 10, 20, 30, 900]);
    let conn = s.connection("127.0.0.1:50123", "example.com:443", "connect");
    assert_eq!(conn.number(), Some(1));
    let hello = hello();
    conn.client_hello(&hello);
    conn.server_flight(&server_flight());
    conn.handshake_done(Some("h2"), &[0x30, 0x01, 0x02]);

    let get = vec![
        Header::new(":method", b"GET"),
        Header::new(":authority", b"example.com"),
        Header::new(":scheme", b"https"),
        Header::new(":path", b"/"),
        Header::new("cookie", b"a=1"),
        Header::new("x-bin", &[0xff, 0xfe]),
        Header::new("cookie", b"b=2"),
    ];
    let priority = Priority { exclusive: true, depends_on: 0, weight: 256 };
    conn.frame(frame(100, Dir::In, 0, 4, 0, 12, Detail::Settings { ack: false, values: vec![(1, 65536), (4, 6291456)] }));
    conn.frame(frame(101, Dir::Out, 0, 4, 1, 0, Detail::Settings { ack: true, values: Vec::new() }));
    conn.frame(frame(102, Dir::In, 0, 8, 0, 4, Detail::WindowUpdate { increment: 15663105 }));
    conn.frame(frame(103, Dir::In, 3, 2, 0, 5, Detail::Priority(Priority { exclusive: false, depends_on: 0, weight: 201 })));
    conn.frame(frame(104, Dir::In, 1, 1, 0x25, 40, Detail::Headers { fields: get, priority: Some(priority), end_stream: true }));
    conn.frame(frame(104, Dir::In, 1, 0, 0, 0, Detail::State("half_closed_remote")));
    // The frames above are on disk now: nothing waits for the connection to end.
    assert_eq!(read(&s, "raw/conn/000001.events.jsonl").lines().count(), 4 + 6);
    conn.h2(&chrome_h2());

    let mut batch = vec![
        frame(200, Dir::Out, 1, 1, 0x4, 9, Detail::Headers { fields: vec![Header::new(":status", b"200")], priority: None, end_stream: false }),
        frame(201, Dir::Out, 1, 0, 0x1, 2, Detail::Data { end_stream: true }),
        frame(201, Dir::Out, 1, 0, 0, 0, Detail::State("closed")),
        frame(202, Dir::In, 0, 6, 0, 8, Detail::Ping { ack: false, opaque: [1, 2, 3, 4, 5, 6, 7, 0xff] }),
        frame(203, Dir::In, 5, 3, 0, 4, Detail::RstStream { code: 8 }),
        frame(204, Dir::Out, 0, 7, 0, 13, Detail::GoAway { last_stream: 5, code: 1, debug: b"why\n".to_vec() }),
        frame(205, Dir::In, 1, 9, 0x4, 3, Detail::Continuation),
        frame(206, Dir::In, 0, 0x4a, 0x81, 3, Detail::Unknown),
    ];
    conn.frames(&mut batch);
    assert!(batch.is_empty());
    conn.identity("nearest", Some("chrome_149"), "the hello has no key share");
    conn.closed();

    let (ja3, ja4) = (hello.ja3(), hello.ja4());
    let json: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    let want = json!({
        "conn": 1,
        "start": "2026-11-29T10:00:00.000Z",
        "end": "2026-11-29T10:00:00.900Z",
        "client": "127.0.0.1:50123",
        "process": null,
        "target": "example.com:443",
        "via": "connect",
        "intercepted": true,
        "alpn": "h2",
        "client_hello": hello.to_json(),
        "server": {"version": 772, "cipher_suite": 4865, "alpn": "h2", "certificate_der": ["MAEC"]},
        "h2": {
            "settings": [[1, 65536], [2, 0], [4, 6291456], [6, 262144]],
            "window_update": 15663105,
            "priorities": [{"stream": 3, "exclusive": false, "depends_on": 0, "weight": 201}],
            "headers_priority": {"exclusive": true, "depends_on": 0, "weight": 256},
            "pseudo_order": [":method", ":authority", ":scheme", ":path"],
            "fingerprint": "1:65536;2:0;4:6291456;6:262144|15663105|3:0:0:201|m,a,s,p",
        },
        "identity": {"kind": "nearest", "profile": "chrome_149", "why": "the hello has no key share"},
    });
    assert_eq!(json, want);
    // The keys come in the order of the format.
    let keys: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["conn", "start", "end", "client", "process", "target", "via", "intercepted", "alpn", "client_hello", "server", "h2", "identity"]);
    assert_eq!(json["client_hello"]["raw"], BASE64.encode(&hello_bytes()[5..]));

    let events = read(&s, "raw/conn/000001.events.jsonl");
    let want = format!(
        r#"{{"t":"2026-11-29T10:00:00.010Z","kind":"tls","event":"client_hello","dir":"in","legacy_version":771,"supported_versions":[],"cipher_suites":[4865,49199],"extensions":[0,16],"sni":"example.com","alpn":["h2"],"ja3":"{ja3}","ja4":"{ja4}"}}
{{"t":"2026-11-29T10:00:00.020Z","kind":"tls","event":"server_hello","dir":"out","version":772,"cipher_suite":4865,"extensions":[43]}}
{{"t":"2026-11-29T10:00:00.030Z","kind":"tls","event":"certificate","dir":"out","count":1,"leaf_bytes":3}}
{{"t":"2026-11-29T10:00:00.030Z","kind":"tls","event":"finished","version":772,"cipher_suite":4865,"alpn":"h2"}}
{{"t":"2026-11-29T10:00:00.100Z","kind":"h2","dir":"in","stream":0,"type":"SETTINGS","flags":[],"length":12,"settings":[[1,65536],[4,6291456]],"ack":false}}
{{"t":"2026-11-29T10:00:00.101Z","kind":"h2","dir":"out","stream":0,"type":"SETTINGS","flags":["ACK"],"length":0,"settings":[],"ack":true}}
{{"t":"2026-11-29T10:00:00.102Z","kind":"h2","dir":"in","stream":0,"type":"WINDOW_UPDATE","flags":[],"length":4,"increment":15663105}}
{{"t":"2026-11-29T10:00:00.103Z","kind":"h2","dir":"in","stream":3,"type":"PRIORITY","flags":[],"length":5,"priority":{{"exclusive":false,"depends_on":0,"weight":201}}}}
{{"t":"2026-11-29T10:00:00.104Z","kind":"h2","dir":"in","stream":1,"type":"HEADERS","flags":["END_STREAM","END_HEADERS","PRIORITY"],"length":40,"headers":[[":method","GET"],[":authority","example.com"],[":scheme","https"],[":path","/"],["cookie","a=1"],["x-bin",{{"base64":"//4="}}],["cookie","b=2"]],"priority":{{"exclusive":true,"depends_on":0,"weight":256}}}}
{{"t":"2026-11-29T10:00:00.104Z","kind":"h2","stream":1,"state":"half_closed_remote"}}
{{"t":"2026-11-29T10:00:00.200Z","kind":"h2","dir":"out","stream":1,"type":"HEADERS","flags":["END_HEADERS"],"length":9,"headers":[[":status","200"]],"priority":null}}
{{"t":"2026-11-29T10:00:00.201Z","kind":"h2","dir":"out","stream":1,"type":"DATA","flags":["END_STREAM"],"length":2,"end_stream":true}}
{{"t":"2026-11-29T10:00:00.201Z","kind":"h2","stream":1,"state":"closed"}}
{{"t":"2026-11-29T10:00:00.202Z","kind":"h2","dir":"in","stream":0,"type":"PING","flags":[],"length":8,"opaque":"01020304050607ff","ack":false}}
{{"t":"2026-11-29T10:00:00.203Z","kind":"h2","dir":"in","stream":5,"type":"RST_STREAM","flags":[],"length":4,"error_code":8}}
{{"t":"2026-11-29T10:00:00.204Z","kind":"h2","dir":"out","stream":0,"type":"GOAWAY","flags":[],"length":13,"last_stream":5,"error_code":1,"debug":"why\n"}}
{{"t":"2026-11-29T10:00:00.205Z","kind":"h2","dir":"in","stream":1,"type":"CONTINUATION","flags":["END_HEADERS"],"length":3}}
{{"t":"2026-11-29T10:00:00.206Z","kind":"h2","dir":"in","stream":0,"type":"UNKNOWN","flags":["0x81"],"length":3,"type_id":74}}
"#,
        ja3 = ja3.hash,
        ja4 = ja4.ja4,
    );
    assert_eq!(events, want);

    let text = read(&s, "tls/000001.txt");
    let want = format!(
        "conn 1  client 127.0.0.1:50123  target example.com:443  via connect  intercepted  alpn h2
10:00:00.000  →  10:00:00.900

>>> CLIENT HELLO (the fields in the client's order; every byte is in raw/conn/000001.json)
ja3       {ja3_text}
ja3 hash  {ja3_hash}
ja4       {ja4}
ja4_r     {ja4_r}
sni       example.com
alpn      h2
version   0x0303  TLS 1.2
supported versions (0)
cipher suites (2)
  0x1301  TLS_AES_128_GCM_SHA256
  0xc02f  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
extensions (2)
  0  server_name  16 bytes
  16  application_layer_protocol_negotiation  5 bytes
groups (0)
signature algorithms (0)
key shares (0)

<<< SERVER HELLO (what the proxy answered)
version       0x0304  TLS 1.3
cipher suite  0x1301  TLS_AES_128_GCM_SHA256
alpn          h2
certificate   1 (the leaf: 3 bytes of DER)

=== HTTP/2 (what the client said before and with its first request)
settings          1:65536, 2:0, 4:6291456, 6:262144
window update     15663105
priorities        3:0:0:201
headers priority  exclusive, depends on 0, weight 256
pseudo-headers    :method, :authority, :scheme, :path
fingerprint       1:65536;2:0;4:6291456;6:262144|15663105|3:0:0:201|m,a,s,p

=== UPSTREAM IDENTITY
nearest chrome_149: the hello has no key share
",
        ja3_text = ja3.text,
        ja3_hash = ja3.hash,
        ja4 = ja4.ja4,
        ja4_r = ja4.ja4_r,
    );
    assert_eq!(text, want);

    // One line in the index, written when the HTTP/2 fingerprint was complete: the
    // identity was not known yet.
    assert_eq!(
        conn_lines(&s),
        [format!(
            r#"{{"kind":"conn","conn":1,"client":"127.0.0.1:50123","process":null,"host":"example.com","ja3":"{}","ja4":"{}","h2":"1:65536;2:0;4:6291456;6:262144|15663105|3:0:0:201|m,a,s,p","identity":null,"file":"tls/000001.txt"}}"#,
            ja3.hash, ja4.ja4
        )]
    );

    for name in ["raw/conn/000001.json", "raw/conn/000001.events.jsonl", "tls/000001.txt"] {
        assert_eq!(mode(&s.dir().join(name)), 0o600, "{name}");
    }
    for name in ["raw/conn", "tls"] {
        assert_eq!(mode(&s.dir().join(name)), 0o700, "{name}");
    }
    // Nothing is left over from writing the record whole.
    let names: Vec<String> = std::fs::read_dir(s.dir().join("raw/conn")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

#[test]
fn the_index_line_is_written_once_when_the_fingerprint_is_complete() {
    let (_tmp, s) = session(&[0]);
    let hello = hello();

    // HTTP/2: not at the end of the handshake, but with the first request.
    let h2 = s.connection("127.0.0.1:1", "example.com:443", "connect");
    h2.client_hello(&hello);
    h2.handshake_done(Some("h2"), b"der");
    assert!(conn_lines(&s).is_empty());
    h2.h2(&chrome_h2());
    assert_eq!(conn_lines(&s).len(), 1);
    // Nothing that comes later writes another.
    h2.identity("mirrored", None, "");
    h2.h2(&chrome_h2());
    h2.closed();
    h2.closed();
    assert_eq!(conn_lines(&s).len(), 1);

    // HTTP/1: when the handshake is done.
    let h1 = s.connection("127.0.0.1:2", "10.0.0.1:8443", "socks5");
    h1.client_hello(&hello);
    h1.identity("plain", None, "asked for");
    h1.handshake_done(Some("http/1.1"), b"der");
    let lines = conn_lines(&s);
    assert_eq!(lines.len(), 2);
    let line: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    // The name the client asked for, not the address it connected to.
    assert_eq!((line["conn"].as_u64(), line["host"].as_str(), line["identity"].as_str()), (Some(2), Some("example.com"), Some("plain")));
    assert!(line["h2"].is_null());
    h1.closed();
    assert_eq!(conn_lines(&s).len(), 2);

    // An HTTP/2 connection that never made a request, a tunnel that was not read and a
    // handshake that failed: when they end.
    let silent = s.connection("127.0.0.1:3", "example.com:443", "connect");
    silent.client_hello(&hello);
    silent.handshake_done(Some("h2"), b"der");
    let tunnel = s.connection("127.0.0.1:4", "pinned.test:443", "connect");
    tunnel.client_hello(&hello);
    let failed = s.connection("127.0.0.1:5", "example.com:443", "connect");
    failed.client_hello(&hello);
    failed.alert("in", "BadCertificate");
    failed.handshake_failed("received fatal alert: BadCertificate");
    assert_eq!(conn_lines(&s).len(), 2);
    silent.closed();
    tunnel.closed();
    failed.closed();
    assert_eq!(conn_lines(&s).len(), 5);
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000004.json")).unwrap();
    assert_eq!(record["intercepted"], false);
    assert!(record["server"].is_null() && record["h2"].is_null() && record["identity"].is_null() && record["alpn"].is_null());
    assert!(read(&s, "tls/000004.txt").starts_with("conn 4  client 127.0.0.1:4  target pinned.test:443  via connect  not read (tunnelled)\n"));
    let events = read(&s, "raw/conn/000005.events.jsonl");
    let events: Vec<&str> = events.lines().collect();
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(events[1].ends_with(r#""kind":"tls","event":"alert","dir":"in","description":"BadCertificate"}"#), "{}", events[1]);
    assert!(events[2].ends_with(r#""kind":"tls","event":"failed","why":"received fatal alert: BadCertificate"}"#), "{}", events[2]);

    // A connection without TLS has a record and no line: there is no fingerprint.
    let plain = s.connection("127.0.0.1:6", "", "plain");
    plain.closed();
    assert_eq!(conn_lines(&s).len(), 5);
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000006.json")).unwrap();
    assert!(record["client_hello"].is_null() && record["target"].is_null());
    assert_eq!((record["via"].as_str(), record["intercepted"].as_bool()), (Some("plain"), Some(true)));
    assert_eq!(
        read(&s, "tls/000006.txt"),
        "conn 6  client 127.0.0.1:6  target -  via plain  intercepted\n10:00:00.000  →  10:00:00.000\n\nnot TLS: the client sent no ClientHello on this connection\n"
    );
    // No events, no events file.
    assert!(!s.dir().join("raw/conn/000006.events.jsonl").exists());

    // The lines are not exchanges: they are not counted and a reader's entries leave them out.
    assert_eq!(s.count(), 0);
    let reader = Session::open(s.dir()).unwrap();
    assert!(reader.entries().unwrap().is_empty());
    assert_eq!(reader.connections().unwrap(), [1, 2, 3, 4, 5, 6]);
}

#[test]
fn client_facts_are_the_hello_and_what_http2_told() {
    let (_tmp, s) = session(&[0]);
    let conn = s.connection("127.0.0.1:1", "example.com:443", "connect");
    assert!(conn.client_facts().is_none());
    conn.client_hello(&hello());
    let facts = conn.client_facts().unwrap();
    assert_eq!(facts.hello, hello());
    assert!(facts.h2.is_none());
    conn.h2(&chrome_h2());
    assert_eq!(conn.client_facts().unwrap().h2, Some(chrome_h2()));
    // A record that is still open says so.
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    assert!(record["end"].is_null());
    assert!(read(&s, "tls/000001.txt").contains("\n10:00:00.000  (open)\n"));
    // Dropping the guard is the connection's end.
    drop(conn.closing());
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    assert_eq!(record["end"], "2026-11-29T10:00:00.000Z");
}

#[test]
fn a_reader_gets_connections_events_and_text() {
    let (_tmp, s) = session(&[0]);
    let conn = s.connection("127.0.0.1:1", "example.com:443", "connect");
    conn.client_hello(&hello());
    conn.frame(frame(5, Dir::In, 1, 0, 1, 7, Detail::Data { end_stream: true }));
    let reader = Session::open(s.dir()).unwrap();
    assert_eq!(reader.connections().unwrap(), [1]);
    assert_eq!(reader.connection_json(1).unwrap(), read(&s, "raw/conn/000001.json"));
    assert_eq!(reader.connection_text(1).unwrap(), read(&s, "tls/000001.txt"));
    let events = reader.connection_events(1).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!((events[0]["kind"].as_str(), events[1]["type"].as_str()), (Some("tls"), Some("DATA")));
    // A last line cut short by a kill is left out.
    let path = s.dir().join("raw/conn/000001.events.jsonl");
    let mut cut = std::fs::read(&path).unwrap();
    cut.extend_from_slice(b"{\"t\":\"2026");
    std::fs::write(&path, cut).unwrap();
    assert_eq!(reader.connection_events(1).unwrap().len(), 2);
    // A connection without events has none; one that does not exist is an error.
    s.connection("127.0.0.1:2", "", "plain");
    assert!(reader.connection_events(2).unwrap().is_empty());
    for missing in [reader.connection_json(9).err(), reader.connection_text(9).err(), reader.connection_events(9).map(|_| ()).err()] {
        assert_eq!(missing.unwrap().kind(), std::io::ErrorKind::NotFound);
    }
}

#[test]
fn a_session_of_stage_1_has_no_connections() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("index.jsonl"), "").unwrap();
    std::fs::create_dir(tmp.path().join("raw")).unwrap();
    let reader = Session::open(tmp.path()).unwrap();
    assert!(reader.connections().unwrap().is_empty());
}

#[test]
fn a_record_that_cannot_be_written_is_complained_about_once_and_fails_nothing() {
    let (_tmp, s) = session(&[0]);
    let conn = s.connection("127.0.0.1:1", "example.com:443", "connect");
    conn.client_hello(&hello());
    assert!(!s.complained.load(Ordering::SeqCst));
    // The directories are gone from under the session.
    std::fs::remove_dir_all(s.dir().join("raw")).unwrap();
    std::fs::remove_dir_all(s.dir().join("tls")).unwrap();
    conn.server_flight(&server_flight());
    assert!(s.complained.load(Ordering::SeqCst));
    conn.handshake_done(Some("h2"), b"der");
    conn.frame(frame(5, Dir::In, 1, 0, 1, 7, Detail::Data { end_stream: true }));
    conn.h2(&chrome_h2());
    conn.identity("plain", None, "");
    conn.closed();
    // What is known stays known to the proxy itself.
    assert!(conn.client_facts().unwrap().h2.is_some());
    // A connection that begins when nothing can be written is one all the same.
    let next = s.connection("127.0.0.1:2", "example.com:443", "connect");
    assert_eq!(next.number(), Some(2));
    next.frame(frame(5, Dir::In, 1, 0, 1, 7, Detail::Data { end_stream: true }));
    next.closed();
}

/// Review finding A7: a hello that stalled, was too long or could not be read left a text
/// that said the connection was not TLS; why the handshake failed was only in the events.
#[test]
fn a_failed_handshake_is_in_the_record_and_the_text_with_its_reason() {
    let (_tmp, s) = session(&[0]);
    // No hello on record: it never became whole.
    let stalled = s.connection("127.0.0.1:1", "example.com:443", "connect");
    stalled.handshake_failed("the client did not finish its ClientHello");
    stalled.closed();
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    assert_eq!(record["handshake_failed"], "the client did not finish its ClientHello");
    assert!(record["client_hello"].is_null());
    assert_eq!(
        read(&s, "tls/000001.txt"),
        "conn 1  client 127.0.0.1:1  target example.com:443  via connect  not read (tunnelled)\n\
         10:00:00.000  →  10:00:00.000\n\
         tls handshake failed: the client did not finish its ClientHello\n\
         \n\
         no ClientHello on record: the client did not send one that could be read to its end\n"
    );

    // A hello on record, and a handshake that failed after it.
    let refused = s.connection("127.0.0.1:2", "example.com:443", "connect");
    refused.client_hello(&hello());
    refused.handshake_failed("received fatal alert: BadCertificate");
    // The reason is there at once, not only when the connection has ended.
    let text = read(&s, "tls/000002.txt");
    assert!(text.contains("  (open)\ntls handshake failed: received fatal alert: BadCertificate\n\n>>> CLIENT HELLO"), "{text}");
    refused.closed();
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000002.json")).unwrap();
    assert_eq!(record["handshake_failed"], "received fatal alert: BadCertificate");

    // Without a failure there is no word of one.
    let fine = s.connection("127.0.0.1:3", "example.com:443", "connect");
    fine.client_hello(&hello());
    fine.closed();
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000003.json")).unwrap();
    assert!(record.get("handshake_failed").is_none() && record.get("events_incomplete").is_none(), "{record}");
    assert!(!read(&s, "tls/000003.txt").contains("failed"));
}

/// Review finding A5: an event log that stopped after a failed write looked like a whole one.
#[test]
fn an_event_log_that_broke_off_is_said_to_be_incomplete() {
    let (_tmp, s) = session(&[0]);
    let conn = s.connection("127.0.0.1:1", "example.com:443", "connect");
    conn.client_hello(&hello());
    assert_eq!(read(&s, "raw/conn/000001.events.jsonl").lines().count(), 1);
    // The log's file can no longer be written: the descriptor the record holds is read-only.
    let path = s.dir().join("raw/conn/000001.events.jsonl");
    conn.log.lock().unwrap().file = Some(std::fs::File::open(&path).unwrap());
    conn.frame(frame(5, Dir::In, 1, 0, 1, 7, Detail::Data { end_stream: true }));
    conn.frame(frame(6, Dir::In, 3, 0, 1, 7, Detail::Data { end_stream: true }));
    assert!(s.complained.load(Ordering::SeqCst));
    assert_eq!(read(&s, "raw/conn/000001.events.jsonl").lines().count(), 1, "a log with a hole in it");
    conn.closed();
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    assert_eq!(record["events_incomplete"], true, "{record}");
    let text = read(&s, "tls/000001.txt");
    assert!(
        text.contains("\nthe event log (raw/conn/000001.events.jsonl) is incomplete: a write to it failed, and nothing was logged from then on\n\n>>> CLIENT HELLO"),
        "{text}"
    );
}

fn conn_index_lines(s: &Session) -> Vec<serde_json::Value> {
    read(s, "index.jsonl").lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|l| l["kind"] == "conn").collect()
}

fn chrome() -> crate::process::Process {
    crate::process::Process { pid: 4211, name: "Google Chrome".into(), path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into() }
}

#[test]
fn the_conn_line_waits_for_the_process_and_names_it() {
    let (_tmp, s) = session(&[0]);
    let conn = s.connection("127.0.0.1:1", "example.com:443", "connect");
    conn.process_awaited();
    conn.client_hello(&hello());
    conn.handshake_done(Some("http/1.1"), b"leaf");
    assert!(conn_index_lines(&s).is_empty(), "the line was written before the answer");
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    assert!(record["process"].is_null());
    assert!(!read(&s, "tls/000001.txt").contains("\nprocess "));

    conn.process(&chrome());
    let want = json!({"pid": 4211, "name": "Google Chrome", "path": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"});
    let lines = conn_index_lines(&s);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["process"], want);
    assert_eq!(lines[0].as_object().unwrap().keys().take(4).collect::<Vec<_>>(), ["kind", "conn", "client", "process"]);
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    assert_eq!(record["process"], want);
    assert!(
        read(&s, "tls/000001.txt").contains("\n10:00:00.000  (open)\nprocess Google Chrome (pid 4211)  /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n"),
        "{}",
        read(&s, "tls/000001.txt")
    );
    // Once, whatever follows.
    drop(conn.closing());
    conn.process(&chrome());
    assert_eq!(conn_index_lines(&s).len(), 1);
}

#[test]
fn a_connection_that_ends_before_the_answer_still_gets_it() {
    let (_tmp, s) = session(&[0]);
    let conn = s.connection("127.0.0.1:1", "example.com:443", "connect");
    conn.process_awaited();
    conn.client_hello(&hello());
    drop(conn.closing());
    assert!(conn_index_lines(&s).is_empty());
    conn.process(&chrome());
    assert_eq!(conn_index_lines(&s)[0]["process"]["pid"], 4211);
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    assert_eq!((record["process"]["pid"].as_u64(), record["end"].is_null()), (Some(4211), false));

    // A connection without a ClientHello has no line, and its record has the process.
    let plain = s.connection("127.0.0.1:2", "", "plain");
    plain.process_awaited();
    drop(plain.closing());
    plain.process(&chrome());
    assert_eq!(conn_index_lines(&s).len(), 1);
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000002.json")).unwrap();
    assert_eq!(record["process"]["name"], "Google Chrome");
}

#[test]
fn a_process_nobody_found_or_never_answered_leaves_the_line_without_one() {
    let (_tmp, s) = session(&[0]);
    let conn = s.connection("127.0.0.1:1", "example.com:443", "connect");
    conn.process_awaited();
    conn.client_hello(&hello());
    conn.handshake_done(Some("http/1.1"), b"leaf");
    conn.process_unknown();
    let lines = conn_index_lines(&s);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].as_object().unwrap().contains_key("process") && lines[0]["process"].is_null());

    // The proxy was stopped while the process was looked for: the record is let go of.
    let conn = s.connection("127.0.0.1:2", "example.com:443", "connect");
    conn.process_awaited();
    conn.client_hello(&hello());
    drop(conn.closing());
    assert_eq!(conn_index_lines(&s).len(), 1);
    drop(conn);
    let lines = conn_index_lines(&s);
    assert_eq!((lines.len(), lines[1]["conn"].as_u64(), lines[1]["process"].is_null()), (2, Some(2), true));

    // A record nobody looks a process up for is as it was: the line at once.
    let conn = s.connection("127.0.0.1:3", "example.com:443", "connect");
    conn.client_hello(&hello());
    conn.handshake_done(Some("http/1.1"), b"leaf");
    assert_eq!(conn_index_lines(&s).len(), 3);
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
fn a_connection_that_begins_while_recording_is_off_is_kept_in_memory_only() {
    let (_tmp, s) = session(&[0]);
    let before = s.connection("127.0.0.1:1", "example.com:443", "connect");
    assert_eq!(before.number(), Some(1));
    s.set_recording(false);
    let (files_before, index_before) = (files(&s), read(&s, "index.jsonl"));

    // Everything a connection can be told, told to one that is not recorded.
    let conn = s.connection("127.0.0.1:2", "example.com:443", "connect");
    assert_eq!(conn.number(), None);
    conn.process_awaited();
    conn.client_hello(&hello());
    conn.intercepted(true);
    conn.server_flight(&server_flight());
    conn.handshake_done(Some("h2"), b"leaf");
    conn.alert("in", "close_notify");
    conn.handshake_failed("for the sake of it");
    conn.h2(&chrome_h2());
    conn.identity("mirrored", None, "");
    conn.frame(frame(5, Dir::In, 1, 0, 1, 7, Detail::Data { end_stream: true }));
    conn.frames(&mut vec![frame(6, Dir::Out, 1, 0, 1, 7, Detail::Data { end_stream: true })]);
    conn.process(&chrome());
    // What the upstream identity is made from is there all the same.
    let facts = conn.client_facts().expect("the hello is kept, recorded or not");
    assert_eq!((&facts.hello, &facts.h2), (&hello(), &Some(chrome_h2())));
    // Its end, after recording is on again: still nothing, and its number was never taken.
    s.set_recording(true);
    drop(conn.closing());
    drop(conn);
    let index_now = read(&s, "index.jsonl");
    assert_eq!(index_now.strip_prefix(index_before.as_str()), Some("{\"kind\":\"recording\",\"on\":true}\n"), "{index_now}");
    assert_eq!(files(&s), files_before);
    assert!(!s.complained.load(Ordering::SeqCst));
    assert_eq!(s.connection("127.0.0.1:3", "example.com:443", "connect").number(), Some(2));

    // One that began recorded is written to its end while recording is off.
    s.set_recording(false);
    before.client_hello(&hello());
    drop(before.closing());
    let record: serde_json::Value = serde_json::from_str(&read(&s, "raw/conn/000001.json")).unwrap();
    assert!(record["client_hello"].is_object() && !record["end"].is_null());
    assert_eq!(conn_index_lines(&s).len(), 1);
}

#[test]
fn frames_that_pass_while_recording_is_off_are_not_logged_and_the_log_says_so() {
    let (_tmp, s) = session(&[0]);
    let events = |s: &Session, id: u64| -> Vec<serde_json::Value> { Session::open(s.dir()).unwrap().connection_events(id).unwrap() };
    let data = |ms: i64, stream: u32| frame(ms, Dir::In, stream, 0, 1, 7, Detail::Data { end_stream: true });
    let secret = |ms: i64, stream: u32| {
        let fields = vec![Header::new(":path", b"/account"), Header::new("cookie", b"session=secret")];
        frame(ms, Dir::In, stream, 1, 5, 30, Detail::Headers { fields, priority: None, end_stream: true })
    };
    let conn = s.connection("127.0.0.1:1", "example.com:443", "connect");
    conn.client_hello(&hello());
    conn.frame(data(1, 1));
    let before = read(&s, "raw/conn/000001.events.jsonl");
    assert_eq!(events(&s, 1).len(), 2);

    s.set_recording(false);
    conn.frame(secret(2, 3));
    conn.frames(&mut vec![data(3, 3), secret(4, 5), frame(5, Dir::In, 5, 0, 0, 0, Detail::State("closed"))]);
    assert_eq!(read(&s, "raw/conn/000001.events.jsonl"), before, "frames were logged while recording was off");

    // On again: the hole is told of once, before what follows it.
    s.set_recording(true);
    conn.frame(data(6, 7));
    conn.frame(data(7, 7));
    let log = read(&s, "raw/conn/000001.events.jsonl");
    assert!(!log.contains("secret") && !log.contains("/account"), "{log}");
    let after = events(&s, 1);
    assert_eq!(after.len(), 5, "{after:#?}");
    assert_eq!(after[2], json!({"t": "2026-11-29T10:00:00.000Z", "kind": "gap", "events": 4, "why": "recording was off"}));
    assert_eq!((after[3]["stream"].as_u64(), after[4]["stream"].as_u64()), (Some(7), Some(7)));

    // A connection that ends inside a hole says so as the last line of its log.
    s.set_recording(false);
    conn.frame(secret(8, 9));
    drop(conn.closing());
    let after = events(&s, 1);
    assert_eq!(after.len(), 6);
    assert_eq!((after[5]["kind"].as_str(), after[5]["events"].as_u64()), (Some("gap"), Some(1)));
    assert!(!read(&s, "raw/conn/000001.events.jsonl").contains("secret"));
    assert!(!s.complained.load(Ordering::SeqCst));
}

/// What a record holds of a client is enough to make that client anew: the hello from its
/// bytes and its record's version, the HTTP/2 opening from its numbers, the first stream.
#[test]
fn a_client_is_made_anew_from_its_record() {
    let (_tmp, s) = session(&[0]);
    let hello = match client_hello(&hello_bytes()) {
        Hello::Complete(hello) => hello,
        other => panic!("{other:?}"),
    };
    let from_disk = |id: u64| serde_json::from_str::<Value>(&read(&s, &format!("raw/conn/{id:06}.json"))).unwrap();

    // HTTP/1: the hello alone.
    let h1 = s.connection("127.0.0.1:50123", "example.com:443", "connect");
    h1.client_hello(&hello);
    assert_eq!(from_disk(1)["client_hello"]["record_version"], 0x0301);
    assert_eq!(facts_from_record(&from_disk(1)), Ok((ClientFacts { hello: hello.clone(), h2: None }, None)));

    // HTTP/2: what the client opened with, and the stream it began on.
    let h2 = s.connection("127.0.0.1:50124", "example.com:443", "connect");
    h2.client_hello(&hello);
    h2.first_stream(3);
    h2.h2(&chrome_h2());
    // Only the first stream is the first.
    h2.first_stream(5);
    h2.closed();
    assert_eq!(from_disk(2)["h2_first_stream"], 3);
    assert_eq!(facts_from_record(&from_disk(2)), Ok((ClientFacts { hello: hello.clone(), h2: Some(chrome_h2()) }, Some(3))));
    assert_eq!(h2.client_facts().as_deref(), Some(&facts_from_record(&from_disk(2)).unwrap().0));

    // A record that does not hold a client says what it lacks.
    let plain = s.connection("127.0.0.1:50125", "", "plain");
    plain.closed();
    assert!(facts_from_record(&from_disk(3)).unwrap_err().contains("no ClientHello"));
    let mut record = from_disk(2);
    record["client_hello"].as_object_mut().unwrap().remove("record_version");
    assert!(facts_from_record(&record).unwrap_err().contains("version"), "a record version was made up");
    let mut record = from_disk(2);
    record["client_hello"]["raw"] = "AAAA".into();
    assert!(facts_from_record(&record).unwrap_err().contains("not a ClientHello"));
    let mut record = from_disk(2);
    record["client_hello"]["raw"] = Value::Null;
    assert!(facts_from_record(&record).unwrap_err().contains("no bytes"));
    let mut record = from_disk(2);
    record["h2"]["settings"] = json!([[1, "many"]]);
    assert!(facts_from_record(&record).unwrap_err().contains("settings"));
    let mut record = from_disk(2);
    record["h2"]["priorities"][0]["weight"] = Value::Null;
    assert!(facts_from_record(&record).unwrap_err().contains("priority"));
}
