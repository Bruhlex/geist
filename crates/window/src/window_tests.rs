//! What the window does that is not pixels: selection, pause, keys, the rows it caches.
//! The one proxy started here listens on loopback and is sent no request.

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use rune::{Key, KeyEvent, Mods, TextEdit};
use geist_core::marks;
use geist_core::upstream::UpstreamConfig;
use geist_core::{Config, Control, Limits, LocalTargets, Probe, Proxy, control};

use crate::demo;
use crate::model::{Row, View};
use crate::window::{Origin, RunState, Tab, WinState, duration_label, size_label, summary};

/// The window on the canned session, as `geist-window SESSION_DIR` opens it.
fn canned() -> (tempfile::TempDir, WinState) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned(&dir).unwrap();
    let s = WinState::of_session(&dir).unwrap();
    (tmp, s)
}

fn press(s: &mut WinState, key: Key) -> bool {
    s.key(&KeyEvent { key, mods: Mods::default() })
}

fn selection(dir: &Path) -> Vec<u64> {
    marks::read(dir).unwrap().selection
}

#[test]
fn the_canned_session_is_what_the_scenes_say_it_is() {
    let (_tmp, s) = canned();
    assert_eq!(s.status.origin, Origin::Session);
    assert_eq!(s.run_state(), RunState::ReadOnly);
    assert_eq!(s.model.len(), 15);
    assert_eq!(s.rows().len(), 15);
    let cart = s.model.entry(4).unwrap();
    assert_eq!((cart.method.as_str(), cart.path.as_str(), cart.status, cart.took_ms, cart.res_bytes), ("POST", "/api/cart", Some(201), Some(182), 1240));
    assert_eq!((cart.process.as_deref(), cart.pid, cart.identity.as_str()), (Some("Google Chrome"), Some(4211), "mirrored"));
    assert_eq!(cart.start, "2026-11-30T10:14:02.150+01:00");
    assert_eq!(summary(cart, false), "201 · 182 ms · 1.2 KB · h2 · mirrored");
    assert_eq!(summary(s.model.entry(11).unwrap(), false), "failed: upstream: connection reset by peer · 30.0 s · h1 · plain");
    assert_eq!(summary(s.model.entry(13).unwrap(), false), "tunnel: passthrough · 12.4 s · 310.0 KB");
    assert_eq!(summary(s.model.entry(14).unwrap(), false), "101 · 8.30 s · h1 · mirrored · WebSocket");
    assert_eq!(summary(s.model.entry(15).unwrap(), false), "in flight · h2 · mirrored");
    assert_eq!(summary(s.model.entry(15).unwrap(), true), "unfinished: the proxy stopped first · h2 · mirrored");
    assert!(s.model.entry(14).unwrap().ws && s.model.entry(15).unwrap().in_flight);
    // The files of a real session are there: the core wrote them.
    for file in ["http/000004.txt", "raw/000004.json", "raw/000004.req", "raw/000004.res", "raw/000015.json"] {
        assert!(s.model.dir().join(file).is_file(), "{file}");
    }

    assert_eq!((size_label(0), size_label(1023), size_label(1240), size_label(98_304), size_label(5 << 20)), ("0 B".into(), "1023 B".into(), "1.2 KB".into(), "96.0 KB".into(), "5.0 MB".into()));
    assert_eq!((duration_label(0), duration_label(999), duration_label(1000), duration_label(8300), duration_label(12_400), duration_label(125_000)), ("0 ms".into(), "999 ms".into(), "1.00 s".into(), "8.30 s".into(), "12.4 s".into(), "2 min 5 s".into()));
}

#[test]
fn selecting_a_row_writes_the_selection_to_marks() {
    let (_tmp, mut s) = canned();
    let dir = s.model.dir().to_path_buf();
    // Somebody (the command line) has bookmarked an exchange already.
    marks::update(&dir, |m| m.entries.entry(7).or_default().bookmark = true).unwrap();
    assert!(!dir.join("marks.json").exists() || selection(&dir).is_empty());

    s.select(Some(4));
    assert_eq!(s.selected, Some(4));
    assert_eq!(selection(&dir), [4], "what `?selected` of the Data API reads");
    assert_eq!(s.model.marks().selection, [4]);
    assert!(s.model.marks().entries[&7].bookmark, "the bookmark was read with it, and was not written over");
    assert!(marks::read(&dir).unwrap().entries[&7].bookmark);

    s.select(Some(9));
    assert_eq!((s.selected, selection(&dir)), (Some(9), vec![9]));
    // An exchange that is not there cannot be selected.
    s.select(Some(999));
    assert_eq!((s.selected, selection(&dir)), (Some(9), vec![9]));
    s.select(None);
    assert_eq!((s.selected, selection(&dir)), (None, vec![]));

    // Selecting does not build the rows again: they do not depend on it.
    let rows = s.rows();
    s.select(Some(2));
    assert!(Rc::ptr_eq(&rows, &s.rows()));

    // Clear hides everything, the selection with it.
    s.clear();
    assert_eq!((s.selected, selection(&dir)), (None, vec![]));
    assert!(s.rows().is_empty());
    assert_eq!(s.status.error, "");
}

/// A proxy for a test: loopback, a free port, everything in `dir`.
fn config(dir: &Path, control: &Path) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        socks: None,
        ca_dir: dir.join("ca"),
        session_dir: dir.join("session"),
        upstream: UpstreamConfig::default(),
        passthrough: Vec::new(),
        focus: Vec::new(),
        probe: Probe::Off,
        control: Control::At(control.to_path_buf()),
        limits: Limits::default(),
        local_targets: LocalTargets::default(),
        api: None,
    }
}

/// Takes what the feed has, as the window does at the start of a frame, until `done`.
fn pump_until(s: &mut WinState, what: &str, done: impl Fn(&WinState) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done(s) {
        s.pump();
        assert!(Instant::now() < deadline, "waited in vain for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn pause_sends_record_off_and_shows_it() {
    let tmp = tempfile::tempdir().unwrap();
    let control: PathBuf = tmp.path().join("c.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(Proxy::start(config(tmp.path(), &control))).unwrap();

    let mut s = WinState::attached(&control, || {}).unwrap();
    assert_eq!(s.status.origin, Origin::Attached);
    assert_eq!(s.status.address, running.http_addr().to_string());
    assert_eq!(s.model.dir(), running.session().dir());
    assert_eq!((s.run_state(), s.run_state().label()), (RunState::Recording, "Recording"));

    // Pause: the proxy is told through its control socket, and the window shows it at once.
    s.toggle_recording();
    assert!(!running.session().recording(), "the proxy was not told");
    assert_eq!((s.run_state(), s.run_state().label()), (RunState::Paused, "Paused"));
    assert_eq!(s.status.error, "");
    assert_eq!(control::request(&control, "status").unwrap()["recording"], false);
    // The index line the proxy wrote for it arrives too, and changes nothing.
    pump_until(&mut s, "the feed to be read", |s| !s.model.recording());
    let index = std::fs::read_to_string(s.model.dir().join("index.jsonl")).unwrap();
    assert_eq!(index, "{\"kind\":\"recording\",\"on\":false}\n");

    s.toggle_recording();
    assert!(running.session().recording());
    assert_eq!(s.run_state(), RunState::Recording);

    // Paused by somebody else (`geist record off`): the window follows the index.
    running.session().set_recording(false);
    pump_until(&mut s, "the other side's pause", |s| s.run_state() == RunState::Paused);

    // The proxy goes away: the window says so, and there is nothing left to pause.
    runtime.block_on(running.stop());
    pump_until(&mut s, "the end of the feed", |s| s.model.stopped());
    assert_eq!((s.run_state(), s.run_state().label()), (RunState::Stopped, "Stopped"));
    s.toggle_recording();
    assert_eq!(s.run_state(), RunState::Stopped);
    assert!(s.status.error.contains("no proxy"), "{}", s.status.error);

    // A session that is only read has no proxy to pause either.
    let (_tmp, mut read) = canned();
    read.toggle_recording();
    assert_eq!(read.run_state(), RunState::ReadOnly);
    assert!(read.status.error.contains("no proxy"), "{}", read.status.error);
}

#[test]
fn attaching_where_no_proxy_answers_fails_with_the_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let Err(e) = WinState::attached(&tmp.path().join("nobody.sock"), || {}) else { panic!("attached to nothing") };
    assert!(e.to_string().contains("no proxy answers"), "{e}");
    let Err(e) = WinState::of_session(tmp.path()) else { panic!("opened a directory that is no session") };
    assert!(e.to_string().contains("is not a session"), "{e}");
}

#[test]
fn arrow_keys_move_the_selection_through_visible_rows() {
    let (_tmp, mut s) = canned();
    let dir = s.model.dir().to_path_buf();
    // Nothing selected: down takes the first row, up the last.
    assert!(press(&mut s, Key::Down));
    assert_eq!((s.selected, s.selected_row()), (Some(1), Some(0)));
    assert_eq!(selection(&dir), [1], "the keys select as a click does");
    s.select(None);
    assert!(press(&mut s, Key::Up));
    assert_eq!(s.selected, Some(15));
    // It stops at the ends.
    assert!(press(&mut s, Key::Down));
    assert_eq!(s.selected, Some(15));
    s.select(Some(1));
    press(&mut s, Key::Up);
    assert_eq!(s.selected, Some(1));
    press(&mut s, Key::Down);
    press(&mut s, Key::Down);
    assert_eq!((s.selected, selection(&dir)), (Some(3), vec![3]));

    // Through what the filter leaves, and nothing else.
    s.filter = TextEdit::new("is:error");
    assert_eq!(s.rows().len(), 3);
    press(&mut s, Key::Down);
    assert_eq!(s.selected, Some(7), "from 3, which the filter hides, to the next row that is shown");
    press(&mut s, Key::Down);
    press(&mut s, Key::Down);
    press(&mut s, Key::Down);
    assert_eq!(s.selected, Some(11));
    press(&mut s, Key::Up);
    assert_eq!(s.selected, Some(10));
    s.select(Some(8));
    press(&mut s, Key::Up);
    assert_eq!(s.selected, Some(7), "from a hidden one upwards");
    s.filter = TextEdit::new("");

    // In the structure view the rows of clients and hosts are stepped over, and what is
    // folded away is not visited.
    s.view = View::Structure;
    s.model.toggle("host:Google Chrome (pid 4211)/cdn.example.net");
    s.select(Some(4));
    let rows = s.rows();
    assert!(matches!(rows[s.selected_row().unwrap()], Row::Entry { seq: 4, depth: 2 }));
    let mut visited = vec![4];
    for _ in 0..20 {
        press(&mut s, Key::Down);
        if visited.last() != s.selected.as_ref() {
            visited.push(s.selected.unwrap());
        }
    }
    // Chrome's shop (1 2 3 4 7 15), its folded CDN (5 6) passed over, the captcha host (8)
    // and the socket (14); then the local client nobody could name (9), curl (10 11) and
    // the phone (12 13): clients and hosts in the order they were first seen.
    assert_eq!(visited, [4, 7, 15, 8, 14, 9, 10, 11, 12, 13]);
    press(&mut s, Key::Up);
    assert_eq!(s.selected, Some(12));

    // Other keys are not the list's, and neither are the arrows with a modifier held.
    assert!(!press(&mut s, Key::Left));
    assert!(!press(&mut s, Key::Enter));
    assert!(!s.key(&KeyEvent { key: Key::Down, mods: Mods { cmd: true, ..Mods::default() } }));
    assert_eq!(s.selected, Some(12));

    // With nothing to show there is nothing to select.
    s.filter = TextEdit::new("nothing-matches-this");
    assert!(press(&mut s, Key::Down));
    assert_eq!(s.selected, Some(12));
    assert_eq!(s.selected_row(), None);
}

#[test]
fn the_selection_is_scrolled_into_view_and_no_further() {
    use crate::window::scroll_for;
    // (row, row height, offset, viewport) -> where to scroll to, if at all.
    assert_eq!(scroll_for(0, 30.0, 0.0, 300.0), None, "already shown");
    assert_eq!(scroll_for(9, 30.0, 0.0, 300.0), None, "the last whole row");
    assert_eq!(scroll_for(10, 30.0, 0.0, 300.0), Some(30.0), "one below: the list moves by a row");
    assert_eq!(scroll_for(3, 30.0, 200.0, 300.0), Some(90.0), "above: to the top");
    assert_eq!(scroll_for(7, 30.0, 200.0, 300.0), None);
    assert_eq!(scroll_for(50, 30.0, 0.0, 0.0), None, "a list that has not been laid out yet");
}

#[test]
fn cached_rows_follow_everything_they_are_built_from() {
    let (_tmp, mut s) = canned();
    let first = s.rows();
    assert_eq!(first.len(), 15);
    assert!(Rc::ptr_eq(&first, &s.rows()), "nothing changed: the same rows, not built again");
    s.tab = Tab::Timing;
    assert!(Rc::ptr_eq(&first, &s.rows()), "the tab of the detail pane is not the list's business");

    s.filter = TextEdit::new("cart");
    assert_eq!(s.rows().len(), 1, "the filter");
    s.filter = TextEdit::new("");
    s.view = View::Structure;
    assert!(s.rows().len() > 15, "the view");
    let open = s.rows().len();
    s.model.toggle("client:192.168.1.23");
    assert!(s.rows().len() < open, "a folded node");
    assert_eq!(s.shown(), (15, 15), "folding hides lines, it does not filter");
    s.filter = TextEdit::new("is:error");
    assert_eq!(s.shown(), (3, 15));
    s.filter = TextEdit::new("");
    s.view = View::Sequence;
    s.model.apply_line(r#"{"seq":16,"t":"2026-11-30T10:14:30.000+01:00","kind":"begin","client":"127.0.0.1:52011","host":"shop.example.com","method":"GET","url":"https://shop.example.com/late","proto":"HTTP/2.0","upstream":"mirror","raw":"raw/000016.json"}"#);
    assert_eq!(s.rows().len(), 16, "a new exchange");
    let before = s.rows();
    marks::update(s.model.dir(), |m| m.entries.entry(2).or_default().bookmark = true).unwrap();
    s.model.reload_marks();
    assert!(!Rc::ptr_eq(&before, &s.rows()), "a mark: a filter may ask for it");
    s.filter = TextEdit::new("is:bookmarked");
    assert_eq!(s.rows().len(), 1);
    s.filter = TextEdit::new("");
    s.clear();
    assert_eq!(s.rows().len(), 0, "clear");
    assert_eq!(s.shown(), (0, 0));
}

#[test]
fn opening_a_session_replaces_what_is_shown() {
    let (_tmp, mut s) = canned();
    s.select(Some(4));
    s.filter = TextEdit::new("cart");
    s.menu = true;
    let other = tempfile::tempdir().unwrap();
    let dir = other.path().join("other");
    demo::canned(&dir).unwrap();
    std::fs::write(dir.join("index.jsonl"), "").unwrap();

    s.open_session(&dir);
    assert_eq!(s.model.dir(), dir);
    assert_eq!((s.selected, s.rows().len(), s.status.origin, s.menu), (None, 0, Origin::Session, false));
    assert_eq!(s.status.error, "");

    // What is no session is said, and the window keeps what it had.
    s.open_session(other.path());
    assert_eq!(s.model.dir(), dir);
    assert!(s.status.error.contains("is not a session"), "{}", s.status.error);
}
