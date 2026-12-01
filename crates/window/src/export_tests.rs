//! What the window writes out of a session and reads into one: Copy as cURL (the core's
//! cURL, which `geist export curl` prints as well), Menu → Export HAR… and Menu → Open HAR….
//! The sessions are made here, by the core, in temporary directories: invented hosts, no
//! proxy, no network.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;
use geist_core::http1::Header;
use geist_core::session::{ExchangeMeta, Outcome, Session};

use crate::compose::curl;
use crate::compose::draft::Draft;
use crate::demo;
use crate::har_ui::HarScope;
use crate::window::WinState;

/// Exchanges whose cURL is hard to get right: HTTP/2 with pseudo-headers and a bracketed
/// URL, a header with no value, JSON, a body with a zero byte, bytes that are no text, a
/// HEAD, a quote in a header, a form.
fn awkward(dir: &Path) {
    let session = Session::create(dir).unwrap();
    let headers = |pairs: &[(&str, &[u8])]| pairs.iter().map(|(name, value)| Header::new(name, value)).collect::<Vec<_>>();
    let one = |method: &str, url: &str, proto: &str, req: Vec<Header>, body: &[u8]| {
        let meta = ExchangeMeta {
            client: "127.0.0.1:50000".into(),
            host: url.split("://").nth(1).and_then(|rest| rest.split(['/', '?']).next()).unwrap_or_default().to_string(),
            method: method.into(),
            url: url.into(),
            proto: proto.into(),
            upstream: "mirror".into(),
            req_headers: req,
            req_headers_normalised: false,
            req_head_raw: None,
            conn: None,
            stream: None,
        };
        let mut record = session.begin(meta).unwrap();
        record.request_body(body).unwrap();
        record.response_head(200, headers(&[("content-type", b"text/plain")]));
        record.response_body(b"ok").unwrap();
        record.finish(Outcome::Complete).unwrap();
    };
    one("GET", "https://shop.example/a?ids=[1,2]&q={x}", "HTTP/2.0", headers(&[(":method", b"GET"), (":authority", b"shop.example"), (":scheme", b"https"), (":path", b"/a?ids=[1,2]&q={x}"), ("accept", b"*/*"), ("x-empty", b"")]), b"");
    one("POST", "http://api.example.org/v1/orders", "HTTP/1.1", headers(&[("Host", b"api.example.org"), ("Content-Type", b"application/json"), ("Content-Length", b"16")]), br#"{"product":"p1"}"#);
    one("PUT", "http://api.example.org/raw", "HTTP/1.1", headers(&[("Host", b"api.example.org"), ("Content-Length", b"5")]), b"a\0b\0c");
    one("POST", "http://api.example.org/bin", "HTTP/1.1", headers(&[("Host", b"api.example.org")]), &[0xff, 0xfe, 0x00, 0x80]);
    one("HEAD", "http://api.example.org/", "HTTP/1.1", headers(&[("Host", b"api.example.org"), ("X-Quote", b"it's")]), b"");
    one("POST", "http://api.example.org/form", "HTTP/1.0", headers(&[("Host", b"api.example.org"), ("Content-Type", b"application/x-www-form-urlencoded")]), b"user=demo&next=%2F");
}

#[test]
fn curl_export_matches_the_windows_copy_as_curl() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, make) in [("canned", demo::canned as fn(&Path) -> std::io::Result<()>), ("awkward", |dir: &Path| Ok(awkward(dir)))] {
        let dir = tmp.path().join(name);
        make(&dir).unwrap();
        let s = WinState::of_session(&dir).unwrap();
        let reader = Session::open(&dir).unwrap();
        let mut compared = 0;
        for entry in reader.entries().unwrap().into_iter().filter(|entry| entry.kind == "http") {
            let seq = entry.seq;
            // What "Copy as cURL" copies, and what `geist export curl` prints: the core's.
            let copied = s.curl_noted_of(seq).unwrap();
            let exported = geist_core::curl::export(&reader, seq).unwrap();
            assert_eq!(copied, exported, "exchange {seq} of {name}");
            // And it is what the window's own renderer makes of the request as Compose has
            // it: the draft of the recorded exchange.
            let raw = reader.raw(seq).unwrap();
            let body = crate::actions::recorded_body(&reader.request_body_path(seq)).unwrap();
            let drafted = curl::render_noted(&Draft::from_entry(&raw, &body), Some(&reader.request_body_path(seq)));
            assert_eq!(drafted, exported, "exchange {seq} of {name}");
            compared += 1;
        }
        assert!(compared >= 6, "{name}: {compared}");
    }
    // The awkward ones say what they must: pseudo-headers are not lines, a bracketed URL
    // needs --globoff, a header without a value is `Name;`, a body that is not text is read
    // from the session's file of it.
    let reader = Session::open(&tmp.path().join("awkward")).unwrap();
    let h2 = geist_core::curl::export(&reader, 1).unwrap().command;
    assert_eq!(h2, "curl 'https://shop.example/a?ids=[1,2]&q={x}' \\\n  --globoff \\\n  --http2 \\\n  -H 'accept: */*' \\\n  -H 'x-empty;'");
    let binary = geist_core::curl::export(&reader, 4).unwrap();
    assert!(binary.command.contains(&format!("--data-binary '@{}'", reader.request_body_path(4).display())), "{}", binary.command);
    assert!(binary.note.is_some_and(|note| note.contains("4 bytes") && note.contains("not text")));
    assert!(geist_core::curl::export(&reader, 5).unwrap().command.starts_with("curl -I 'http://api.example.org/' \\\n  --http1.1 \\\n  -H 'Host: api.example.org' \\\n  -H 'X-Quote: it'\\''s'"));
    assert!(geist_core::curl::export(&reader, 99).is_err());
}

fn pump_until(s: &mut WinState, what: &str, done: impl Fn(&WinState) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done(s) {
        s.pump();
        assert!(Instant::now() < deadline, "waited in vain for {what}: status {:?} {:?}", s.status.error, s.status.notice);
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn seqs_of(file: &Path) -> Vec<u64> {
    let har: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    har["log"]["entries"].as_array().unwrap().iter().map(|entry| entry["_geist"]["seq"].as_u64().unwrap()).collect()
}

#[test]
fn export_har_writes_the_session_the_selection_or_what_the_filter_shows() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned(&dir).unwrap();
    let mut s = WinState::of_session(&dir).unwrap();
    let reader = Session::open(&dir).unwrap();
    let exchanges: Vec<u64> = reader.entries().unwrap().into_iter().filter(|e| e.kind == "http").map(|e| e.seq).collect();

    // Menu, "Export HAR…": what there is to choose from, and how many each is.
    let tunnel = reader.entries().unwrap().into_iter().find(|e| e.kind == "tunnel").expect("the canned session has a tunnel").seq;
    s.menu = true;
    s.select_many(&[3, 4, tunnel]);
    s.filter = rune::TextEdit::new("host:cdn");
    s.ask_export_har();
    assert!(!s.menu);
    let sheet = s.har_export.as_ref().expect("the sheet is open");
    let counts: Vec<(HarScope, usize)> = sheet.choices.clone();
    let shown: Vec<u64> = s.har_seqs(HarScope::Shown);
    assert!(!shown.is_empty() && shown.iter().all(|seq| reader.raw(*seq).unwrap().host.contains("cdn")), "{shown:?}");
    // A tunnel is no exchange: a HAR has no place for it.
    assert_eq!(s.har_seqs(HarScope::Selection), [3, 4]);
    assert_eq!(counts, [(HarScope::Session, exchanges.len()), (HarScope::Selection, 2), (HarScope::Shown, shown.len())]);

    for (scope, expected) in [(HarScope::Session, exchanges.clone()), (HarScope::Selection, vec![3, 4]), (HarScope::Shown, shown.clone())] {
        let file = tmp.path().join(format!("{scope:?}.har"));
        s.export_har(scope, file.clone());
        pump_until(&mut s, "the export", |s| !s.har_busy);
        assert_eq!(seqs_of(&file), expected, "{scope:?}");
        assert!(s.status.notice.contains(&format!("{} exchange", expected.len())) && s.status.notice.contains(&file.display().to_string()), "{}", s.status.notice);
    }
    // A file that cannot be written is said so, and nothing is left half written.
    s.export_har(HarScope::Session, tmp.path().join("no such dir").join("x.har"));
    pump_until(&mut s, "the export", |s| !s.har_busy);
    assert!(s.status.error.contains("no such dir"), "{}", s.status.error);

    // A file that is there is replaced by one that is the user's alone, whatever its
    // permissions were; an export that fails (here: a record of the session went missing)
    // leaves it as it was, and nothing beside it.
    use std::os::unix::fs::PermissionsExt as _;
    let there = tmp.path().join("there.har");
    std::fs::write(&there, b"what was there").unwrap();
    std::fs::set_permissions(&there, std::fs::Permissions::from_mode(0o644)).unwrap();
    s.export_har(HarScope::Selection, there.clone());
    pump_until(&mut s, "the export", |s| !s.har_busy);
    assert_eq!(seqs_of(&there), [3, 4]);
    assert_eq!(std::fs::metadata(&there).unwrap().permissions().mode() & 0o777, 0o600, "the HAR kept the permissions of the file it replaced");
    std::fs::write(&there, b"what was there").unwrap();
    std::fs::remove_file(dir.join("raw/000004.json")).unwrap();
    s.status.error.clear();
    s.export_har(HarScope::Selection, there.clone());
    pump_until(&mut s, "the export", |s| !s.har_busy);
    assert!(s.status.error.contains("there.har"), "{}", s.status.error);
    assert_eq!(std::fs::read(&there).unwrap(), b"what was there", "a failed export changed the file that was there");
    let beside: Vec<String> = std::fs::read_dir(tmp.path()).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).filter(|name| name.contains("there")).collect();
    assert_eq!(beside, ["there.har"]);
}

#[test]
fn open_har_opens_an_imported_session_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned(&dir).unwrap();
    let file = tmp.path().join("canned.har");
    let mut out = Vec::new();
    let count = geist_core::har::export(&Session::open(&dir).unwrap(), None, &mut out).unwrap();
    std::fs::write(&file, out).unwrap();

    let mut s = WinState::of_session(&dir).unwrap();
    // Where imported sessions go: here, the test's own directory.
    s.imports_dir = Some(tmp.path().join("imports"));
    s.open_har(file.clone());
    pump_until(&mut s, "the import", |s| !s.har_busy);
    assert_eq!(s.status.error, "");
    let opened = s.model.dir().to_path_buf();
    assert!(opened.starts_with(tmp.path().join("imports")), "{}", opened.display());
    assert!(opened.join(geist_core::har::IMPORTED_FILE).is_file());
    assert_eq!(s.model.len(), count);
    // Read-only: no proxy is followed, nothing can be recorded into it.
    assert!(s.proxy().is_none());
    assert!(s.status.notice.contains(&format!("{count} exchanges")) && s.status.notice.contains("canned.har"), "{}", s.status.notice);
    // A file that is no HAR opens nothing, and the session shown stays.
    std::fs::write(tmp.path().join("bad.har"), b"{\"log\": 1}").unwrap();
    s.open_har(tmp.path().join("bad.har"));
    pump_until(&mut s, "the import", |s| !s.har_busy);
    assert!(s.status.error.contains("bad.har"), "{}", s.status.error);
    assert_eq!(s.model.dir(), opened);
}

/// A HAR file whose times are out of range (a start in the last second of the year 9999)
/// opens as any other; and the menu is never left "busy".
#[test]
fn open_har_takes_times_out_of_range() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned(&dir).unwrap();
    let file = tmp.path().join("late.har");
    let entry = serde_json::json!({
        "startedDateTime": "9999-12-31T23:59:59Z", "time": 1e300,
        "request": {"method": "GET", "url": "http://a.test/", "httpVersion": "http/1.1", "headers": []},
        "response": {"status": 200, "httpVersion": "http/1.1", "headers": [], "content": {"size": 2, "mimeType": "text/plain", "text": "ok"}},
        "timings": {"send": 0, "wait": 1e15, "receive": 0}
    });
    std::fs::write(&file, serde_json::to_vec(&serde_json::json!({"log": {"version": "1.2", "creator": {"name": "x", "version": "1"}, "entries": [entry]}})).unwrap()).unwrap();
    let mut s = WinState::of_session(&dir).unwrap();
    s.imports_dir = Some(tmp.path().join("imports"));
    s.open_har(file);
    pump_until(&mut s, "the import", |s| !s.har_busy);
    assert_eq!(s.status.error, "");
    assert_eq!(s.model.len(), 1);
}

/// A worker that fails — a panic, whatever its cause — still hands back what it was for:
/// the window is not left waiting for it, and no flag stays set (here: the HAR menu's
/// "busy"). Nor does a worker that could not be started.
#[test]
fn a_worker_that_panics_leaves_nothing_stuck() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned(&dir).unwrap();
    let mut s = WinState::of_session(&dir).unwrap();
    s.har_busy = true;
    s.jobs.run(|| panic!("a worker that fails"), |why| crate::actions::Done::HarOpened { file: "x.har".into(), result: Err(why) });
    pump_until(&mut s, "the worker's end", |s| !s.har_busy);
    assert!(s.status.error.contains("a worker that fails"), "{}", s.status.error);
    // What an export and an import hand back when they fail: each lets go of the menu.
    for (n, file) in ["x.har", "y.har"].into_iter().enumerate() {
        s.status.error.clear();
        s.har_busy = true;
        let path = tmp.path().join(file);
        if n == 0 {
            s.jobs.run(|| panic!("an export that fails"), move |why| crate::actions::Done::HarExported { result: Err(format!("{}: {why}", path.display())) });
        } else {
            s.jobs.run(|| panic!("an import that fails"), move |why| crate::actions::Done::HarOpened { result: Err(why), file: path });
        }
        pump_until(&mut s, "the worker's end", |s| !s.har_busy);
        assert!(s.status.error.contains("that fails"), "{}", s.status.error);
    }
}
