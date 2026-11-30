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
        bridge: None,
        rules: None,
        breakpoint_timeout: None,
        wireguard: None,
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

fn text(key: &str) -> Key {
    Key::Text(key.into())
}

fn mark_of(dir: &Path, seq: u64) -> Option<marks::Mark> {
    marks::read(dir).unwrap().entries.get(&seq).cloned()
}

#[test]
fn the_b_key_bookmarks_the_selected_rows_in_marks_json() {
    let (_tmp, mut s) = canned();
    let dir = s.model.dir().to_path_buf();
    // With nothing selected there is nothing to mark: the key is not the list's.
    assert!(!press(&mut s, text("b")));
    assert!(!dir.join("marks.json").exists());

    s.select(Some(4));
    assert!(press(&mut s, text("b")));
    assert_eq!(mark_of(&dir, 4), Some(marks::Mark { bookmark: true, ..marks::Mark::default() }), "what the Data API's ?bookmarked reads");
    assert!(s.model.marks().entries[&4].bookmark, "and the window shows it without reading the file again");
    assert_eq!(selection(&dir), [4], "the selection is still what it was");
    s.filter = TextEdit::new("is:bookmarked");
    assert_eq!(s.rows().len(), 1, "the rows follow");
    s.filter = TextEdit::new("");

    // A second press takes it back, and a mark with nothing set is not kept.
    assert!(press(&mut s, text("b")));
    assert_eq!(mark_of(&dir, 4), None);
    assert!(!s.model.marks().entries.contains_key(&4));

    // `s` strikes through, and takes that back.
    assert!(press(&mut s, text("s")));
    assert_eq!(mark_of(&dir, 4), Some(marks::Mark { strike: true, ..marks::Mark::default() }));
    s.filter = TextEdit::new("is:struck");
    assert_eq!(s.rows().len(), 1);
    s.filter = TextEdit::new("");
    assert!(press(&mut s, text("s")));
    assert_eq!(mark_of(&dir, 4), None);

    // What somebody else has said about another exchange meanwhile is not written over.
    marks::update(&dir, |m| m.entries.entry(7).or_default().highlight = Some("red".into())).unwrap();
    assert!(press(&mut s, text("b")));
    let written = marks::read(&dir).unwrap();
    assert!(written.entries[&4].bookmark && written.entries[&7].highlight.as_deref() == Some("red"));

    // With a modifier held, in capitals, or in Compose, the key is somebody else's.
    assert!(!s.key(&KeyEvent { key: text("b"), mods: Mods { cmd: true, ..Mods::default() } }));
    assert!(!press(&mut s, text("B")));
    assert!(!press(&mut s, text("x")));
    assert!(marks::read(&dir).unwrap().entries[&4].bookmark);
    assert_eq!(s.status.error, "");
}

#[test]
fn number_keys_set_and_clear_the_highlight() {
    let (_tmp, mut s) = canned();
    let dir = s.model.dir().to_path_buf();
    assert!(!press(&mut s, text("1")), "nothing is selected");
    s.select(Some(7));
    // 1 to 8, in the order of the colours.
    for (n, colour) in marks::COLOURS.iter().enumerate() {
        assert!(press(&mut s, text(&(n + 1).to_string())));
        assert_eq!(mark_of(&dir, 7).and_then(|mark| mark.highlight).as_deref(), Some(*colour), "key {}", n + 1);
        assert_eq!(s.model.marks().entries[&7].highlight.as_deref(), Some(*colour));
    }
    assert_eq!(marks::COLOURS, ["red", "orange", "yellow", "green", "blue", "purple", "pink", "gray"]);
    assert!(!press(&mut s, text("9")), "there is no ninth colour");
    assert_eq!(mark_of(&dir, 7).and_then(|mark| mark.highlight).as_deref(), Some("gray"));

    // 0 clears the colour and nothing else.
    assert!(press(&mut s, text("b")));
    assert!(press(&mut s, text("0")));
    assert_eq!(mark_of(&dir, 7), Some(marks::Mark { bookmark: true, ..marks::Mark::default() }));
    assert!(press(&mut s, text("b")));
    assert!(press(&mut s, text("0")), "clearing what is clear is still the list's key");
    assert_eq!(mark_of(&dir, 7), None);
    assert_eq!(s.status.error, "");
}

#[test]
fn marks_are_set_on_everything_that_is_selected() {
    use crate::window::MarkChange;
    let (_tmp, mut s) = canned();
    let dir = s.model.dir().to_path_buf();
    // Three rows, a tunnel among them.
    s.select_many(&[3, 4, 13]);
    assert!(press(&mut s, text("3")));
    for seq in [3, 4, 13] {
        assert_eq!(mark_of(&dir, seq).and_then(|mark| mark.highlight).as_deref(), Some("yellow"), "exchange {seq}");
    }
    assert_eq!(mark_of(&dir, 5), None, "and nothing else");
    assert_eq!(selection(&dir), [3, 4, 13]);

    // One of them is bookmarked already (the command line did it): `b` bookmarks the
    // rest, and only when all of them are does it take the bookmark off.
    marks::update(&dir, |m| m.entries.entry(4).or_default().bookmark = true).unwrap();
    s.model.reload_marks();
    assert!(press(&mut s, text("b")));
    assert!([3, 4, 13].iter().all(|seq| mark_of(&dir, *seq).unwrap().bookmark));
    assert!(press(&mut s, text("b")));
    assert!([3, 4, 13].iter().all(|seq| !mark_of(&dir, *seq).unwrap().bookmark));

    // Strikethrough the same way; the colour stays.
    marks::update(&dir, |m| m.entries.entry(13).or_default().strike = true).unwrap();
    s.model.reload_marks();
    assert!(press(&mut s, text("s")));
    assert!([3, 4, 13].iter().all(|seq| mark_of(&dir, *seq) == Some(marks::Mark { bookmark: false, highlight: Some("yellow".into()), strike: true })));
    assert!(press(&mut s, text("s")));
    assert!(press(&mut s, text("0")));
    assert!([3, 4, 13].iter().all(|seq| mark_of(&dir, *seq).is_none()));

    // The menu does what the keys do.
    s.context = Some(rune::PointerPress { x: 10.0, y: 10.0 });
    s.mark(MarkChange::Highlight(Some("pink")));
    assert!(s.context.is_none(), "and closes");
    s.mark(MarkChange::Bookmark);
    s.mark(MarkChange::Strike);
    assert!([3, 4, 13].iter().all(|seq| mark_of(&dir, *seq) == Some(marks::Mark { bookmark: true, highlight: Some("pink".into()), strike: true })));
    s.mark(MarkChange::Highlight(None));
    assert!([3, 4, 13].iter().all(|seq| mark_of(&dir, *seq).unwrap().highlight.is_none()));

    // In a session that cannot be written to, the reason is said.
    let (_other, mut gone) = canned();
    gone.select(Some(1));
    std::fs::remove_dir_all(gone.model.dir()).unwrap();
    assert!(press(&mut gone, text("b")));
    assert!(gone.status.error.contains("marks.json"), "{}", gone.status.error);
}

#[test]
fn find_lists_hits_and_a_hit_opens_its_exchange_and_tab() {
    use crate::find::Place;
    use crate::viewers::Viewer;
    use crate::window::{FIND_KEY, Screen};
    let (_tmp, mut s) = canned();
    let find = KeyEvent { key: Key::Command('f'), mods: Mods { cmd: true, ..Mods::default() } };
    // From Compose too: what is searched is the traffic.
    s.screen = Screen::Compose;
    assert!(s.shortcut(&find));
    assert_eq!(s.screen, Screen::Traffic);
    assert!(s.find.is_some());
    assert_eq!(s.focus, Some(FIND_KEY));

    let look_for = |s: &mut WinState, needle: &str| {
        s.find.as_mut().unwrap().query = TextEdit::new(needle);
        s.find_changed();
        pump_until(s, "the search", |s| s.find.as_ref().is_some_and(|find| find.done()));
        s.find.as_ref().unwrap().hits.iter().map(|hit| (hit.seq, hit.place)).collect::<Vec<_>>()
    };
    assert_eq!(look_for(&mut s, "seen_fees"), [(4, Place::ResponseHeader)]);
    s.detail.view.response = Viewer::Json;
    s.open_hit(0);
    assert_eq!((s.selected, s.tab, s.detail.view.response), (Some(4), Tab::Response, Viewer::Headers));
    assert_eq!(selection(s.model.dir()), [4]);
    assert_eq!(s.find.as_ref().unwrap().at, Some(0));

    // A hit in a body opens the body; a viewer that shows the body already is kept.
    assert_eq!(look_for(&mut s, "listing_id"), [(10, Place::RequestBody), (8, Place::RequestBody), (4, Place::RequestBody)]);
    assert_eq!(s.find.as_ref().unwrap().at, None, "new hits: none of them is open");
    s.open_hit(1);
    assert_eq!((s.selected, s.tab, s.detail.view.request), (Some(8), Tab::Request, Viewer::Text));
    s.detail.view.request = Viewer::Json;
    s.open_hit(2);
    assert_eq!((s.selected, s.tab, s.detail.view.request), (Some(4), Tab::Request, Viewer::Json));

    // A message of a WebSocket is opened in its list.
    assert_eq!(look_for(&mut s, "another buyer"), [(14, Place::WebSocket)]);
    s.open_hit(0);
    assert_eq!((s.selected, s.tab, s.detail.view.message), (Some(14), Tab::WebSocket, Some(2)));
    assert_eq!(look_for(&mut s, "pinned.example"), [(13, Place::Url)]);
    s.open_hit(0);
    assert_eq!((s.selected, s.tab), (Some(13), Tab::Overview));
    s.open_hit(99);
    assert_eq!(s.selected, Some(13), "a hit that is not there opens nothing");

    // An empty field finds nothing and searches nothing; the case switch searches again.
    assert_eq!(look_for(&mut s, ""), []);
    assert_eq!(look_for(&mut s, "MAX-AGE"), [(4, Place::ResponseHeader)]);
    s.toggle_find_case();
    pump_until(&mut s, "the search", |s| s.find.as_ref().is_some_and(|find| find.done()));
    assert!(s.find.as_ref().unwrap().hits.is_empty());

    // The same key again goes back to the field; closing ends the search.
    assert!(s.shortcut(&find));
    assert!(s.find.is_some());
    s.close_find();
    assert!(s.find.is_none());
    // Another session has other things to find.
    assert!(s.shortcut(&find));
    let other = tempfile::tempdir().unwrap();
    let dir = other.path().join("other");
    demo::canned(&dir).unwrap();
    s.open_session(&dir);
    assert!(s.find.is_none());
}

#[test]
fn a_closed_draft_is_kept_to_be_reopened() {
    use crate::compose::CLOSED_KEPT;
    use crate::window::Screen;
    let (_tmp, mut s) = canned();
    let reopen = KeyEvent { key: Key::Command('t'), mods: Mods { cmd: true, shift: true, ..Mods::default() } };
    assert!(!s.shortcut(&reopen), "nothing was closed");

    // A draft that was never saved, closed: it is said, and it comes back as it was.
    s.edit_in_compose(4);
    let made = s.compose.current().unwrap().draft.clone();
    assert!(s.compose.current().unwrap().unsaved());
    s.compose.close(0);
    assert!(s.compose.open.is_empty());
    assert_eq!(s.compose.closed.len(), 1);
    assert!(s.compose.notice.contains("Reopen"), "{}", s.compose.notice);
    s.screen = Screen::Traffic;
    assert!(s.shortcut(&reopen));
    assert_eq!(s.screen, Screen::Compose);
    assert_eq!(s.compose.current().map(|open| &open.draft), Some(&made));
    assert_eq!(s.compose.current().unwrap().edits.url.text, made.url, "its fields are filled again");
    assert!(s.compose.closed.is_empty());
    assert!(!s.shortcut(&reopen));

    // An empty draft nobody typed into is not worth keeping.
    s.compose.close(0);
    s.compose.closed.clear();
    s.compose.new_draft();
    s.compose.close(0);
    assert!(s.compose.closed.is_empty());

    // A saved request with changes that were not saved: reopened with the changes, and
    // still the saved request's tab.
    s.edit_in_compose(3);
    s.compose.save_current(0);
    let id = s.compose.current().unwrap().draft.id;
    let open = s.compose.current_mut().unwrap();
    open.draft.method = "PUT".into();
    assert!(open.unsaved());
    s.compose.close(0);
    assert!(s.compose.reopen_closed());
    let open = s.compose.current().unwrap();
    assert_eq!((open.draft.id, open.draft.method.as_str(), open.unsaved()), (id, "PUT", true));
    assert_eq!(open.saved.as_ref().map(|saved| saved.method.as_str()), Some("GET"));
    // Reopened while the request is open again from the list: that tab, not a second one.
    s.compose.close(0);
    s.compose.open_saved(id);
    assert!(s.compose.reopen_closed());
    assert_eq!(s.compose.open.len(), 1);

    // The last ten that were closed, the last one first.
    s.compose.close(0);
    s.compose.closed.clear();
    for n in 0..CLOSED_KEPT + 3 {
        let open = s.compose.new_draft();
        open.draft.set_url(&format!("https://shop.example.com/{n}"));
        s.compose.close(0);
    }
    assert_eq!((CLOSED_KEPT, s.compose.closed.len()), (10, 10));
    for n in (3..CLOSED_KEPT + 3).rev() {
        assert!(s.compose.reopen_closed());
        assert_eq!(s.compose.current().unwrap().draft.url, format!("https://shop.example.com/{n}"));
    }
    assert!(!s.compose.reopen_closed());
}

/// A `networksetup` that exists only here: one service that has no proxy set. It keeps
/// what it was asked to run and runs nothing.
#[derive(Default)]
struct Network {
    reads: Vec<Vec<String>>,
    sets: Vec<Vec<String>>,
    /// The command of this name exits with 1 (`-setwebproxy`: pointing a service at a proxy).
    fail: Option<&'static str>,
}

struct FakeRunner(std::sync::Arc<std::sync::Mutex<Network>>);

impl geist_core::trust::Runner for FakeRunner {
    fn run(&mut self, program: &str, args: &[String]) -> std::io::Result<i32> {
        assert_eq!(program, "networksetup");
        let mut network = self.0.lock().unwrap();
        network.sets.push(args.to_vec());
        Ok(if network.fail == Some(args[0].as_str()) { 1 } else { 0 })
    }

    fn output(&mut self, program: &str, args: &[String]) -> std::io::Result<(i32, String)> {
        assert_eq!(program, "networksetup");
        self.0.lock().unwrap().reads.push(args.to_vec());
        let said = match args[0].as_str() {
            "-listallnetworkservices" => "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\n",
            "-getwebproxy" | "-getsecurewebproxy" | "-getsocksfirewallproxy" => "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n",
            "-getproxybypassdomains" => "There aren't any bypass domains set on Wi-Fi.\n",
            other => panic!("the window asked networksetup for {other}"),
        };
        Ok((0, said.to_string()))
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_system_proxy_is_switched_through_the_runner_it_is_given() {
    use std::sync::{Arc, Mutex};
    let tmp = tempfile::tempdir().unwrap();
    let control: PathBuf = tmp.path().join("c.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(Proxy::start(config(tmp.path(), &control))).unwrap();
    let port = running.http_addr().port().to_string();
    let state = tmp.path().join("ca/system-proxy.json");

    let mut s = WinState::attached(&control, || {}).unwrap();
    assert!(!s.status.system_proxy);
    assert!(!s.can_switch_system_proxy(), "a window that was given no runner offers no switch");
    s.switch_system_proxy();
    assert!(!s.system_busy && s.status.error.contains("cannot switch the system proxy"), "{}", s.status.error);

    // The real one cannot be had here, whoever asks.
    let Err(refused) = crate::actions::system_runner() else { panic!("a test was handed the real networksetup") };
    assert!(refused.to_string().contains("never run"), "{refused}");

    let network = Arc::new(Mutex::new(Network::default()));
    let handed = network.clone();
    s.runners = Some(Arc::new(move || Ok(Box::new(FakeRunner(handed.clone())))));
    // Where the proxy keeps what the system had: its own directory, a temporary one here.
    s.config_dir = Some(tmp.path().join("ca"));
    assert!(s.can_switch_system_proxy());

    // On: asked on a worker, and said in the status line when it is through.
    s.switch_system_proxy();
    assert!(s.system_busy, "the window does not wait for it");
    s.switch_system_proxy();
    pump_until(&mut s, "the switch", |s| !s.system_busy);
    assert_eq!(s.status.error, "");
    assert!(s.status.system_proxy);
    assert!(s.status.notice.contains("System proxy on") && s.status.notice.contains("Wi-Fi"), "{}", s.status.notice);
    assert!(state.is_file(), "what the system had is saved where `geist system-proxy off` finds it");
    assert_eq!(control::request(&control, "status").unwrap()["system_proxy"], true, "the proxy says the same");
    {
        let network = network.lock().unwrap();
        let on: Vec<String> = ["-setwebproxy", "Wi-Fi", "127.0.0.1", &port].map(String::from).to_vec();
        assert!(network.sets.contains(&on), "{:?}", network.sets);
        assert_eq!(network.sets.len(), 3, "once, although it was pressed twice: web, secure web, the bypass list");
        assert!(network.sets.iter().all(|set| set[1] == "Wi-Fi"), "a service that is switched off is left alone");
    }

    // Off: what was there is put back.
    network.lock().unwrap().sets.clear();
    s.switch_system_proxy();
    pump_until(&mut s, "the switch", |s| !s.system_busy);
    assert_eq!(s.status.error, "");
    assert!(!s.status.system_proxy);
    assert!(s.status.notice.contains("System proxy off"), "{}", s.status.notice);
    assert!(!state.exists());
    let off: Vec<String> = ["-setwebproxystate", "Wi-Fi", "off"].map(String::from).to_vec();
    assert!(network.lock().unwrap().sets.contains(&off));

    // On, and the first setting cannot be changed: the error is shown in its own words,
    // and the window does not say the system points here.
    network.lock().unwrap().fail = Some("-setwebproxy");
    s.switch_system_proxy();
    pump_until(&mut s, "the switch", |s| !s.system_busy);
    assert!(!s.status.system_proxy);
    assert!(s.status.error.contains("networksetup -setwebproxy Wi-Fi 127.0.0.1") && s.status.error.contains("failed with exit code 1"), "{}", s.status.error);
    assert!(s.status.error.contains("put back"), "{}", s.status.error);
    assert_eq!(s.status.notice, "");
    assert!(!state.exists(), "nothing is left to put back");

    // A runner that cannot be had at all is said too.
    s.runners = Some(Arc::new(|| Err(std::io::Error::other("no runner today"))));
    s.switch_system_proxy();
    pump_until(&mut s, "the switch", |s| !s.system_busy);
    assert!(s.status.error.contains("no runner today"), "{}", s.status.error);

    // Left on by somebody (`geist system-proxy on`): the window shows it when it
    // attaches, and can put it back even when the proxy has gone.
    network.lock().unwrap().fail = None;
    let handed = network.clone();
    geist_core::sysproxy::on(&tmp.path().join("ca"), running.http_addr(), None, &mut FakeRunner(network.clone())).unwrap();
    let mut late = WinState::attached(&control, || {}).unwrap();
    assert!(late.status.system_proxy, "from the proxy's status");
    late.runners = Some(Arc::new(move || Ok(Box::new(FakeRunner(handed.clone())))));
    late.config_dir = Some(tmp.path().join("ca"));
    runtime.block_on(running.stop());
    pump_until(&mut late, "the end of the feed", |s| s.model.stopped());
    assert!(late.can_switch_system_proxy());
    late.switch_system_proxy();
    pump_until(&mut late, "the switch", |s| !s.system_busy);
    assert!(!late.status.system_proxy && !state.exists(), "{}", late.status.error);
    // With no proxy and nothing to put back there is nothing to switch.
    assert!(!late.can_switch_system_proxy());
}

#[test]
fn the_menu_starts_and_stops_the_windows_own_proxy() {
    use crate::actions::Launched;
    let (tmp, mut s) = canned();
    let read_only = s.model.dir().to_path_buf();
    assert!(!s.can_start_proxy(), "a window that was given no launcher cannot start one");
    let (dir, control) = (tmp.path().join("own"), tmp.path().join("own.sock"));
    let (at, socket) = (dir.clone(), control.clone());
    s.launcher = Some(std::sync::Arc::new(move || {
        std::fs::create_dir_all(&at)?;
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let running = runtime.block_on(Proxy::start(config(&at, &socket)))?;
        Ok(Launched::Own(running, runtime))
    }));
    assert!(s.can_start_proxy() && !s.can_stop_proxy());

    s.menu = true;
    s.start_proxy();
    assert!(!s.menu);
    pump_until(&mut s, "the window's own proxy", |s| s.status.origin == Origin::Own);
    assert_eq!(s.run_state(), RunState::Recording);
    assert_eq!(s.model.dir(), dir.join("session"));
    assert!(s.status.notice.contains("Started a proxy on 127.0.0.1:"), "{}", s.status.notice);
    assert!(control::request(&control, "status").is_ok());
    assert!(!s.can_start_proxy() && s.can_stop_proxy());

    // Not while the system points at it: that would leave the system without a network.
    s.status.system_proxy = true;
    s.stop_proxy();
    assert_eq!(s.run_state(), RunState::Recording);
    assert!(s.status.error.contains("switch it off first"), "{}", s.status.error);
    s.status.system_proxy = false;

    // Stop: the proxy ends in order, and what it recorded stays to be read.
    s.stop_proxy();
    assert_eq!(s.run_state(), RunState::Stopped);
    assert!(control::request(&control, "status").is_err(), "the proxy still answers");
    assert_eq!(s.model.dir(), dir.join("session"));
    assert!(s.status.notice.contains("stopped"), "{}", s.status.notice);
    assert!(s.can_start_proxy() && !s.can_stop_proxy());
    assert!(read_only.join("index.jsonl").is_file());

    // A proxy somebody else started is not the window's to stop.
    let other: PathBuf = tmp.path().join("other.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(Proxy::start(config(&tmp.path().join("other"), &other))).unwrap();
    let mut attached = WinState::attached(&other, || {}).unwrap();
    assert!(!attached.can_stop_proxy() && !attached.can_start_proxy());
    attached.stop_proxy();
    assert!(control::request(&other, "status").is_ok());
    assert!(attached.status.error.contains("not this window's"), "{}", attached.status.error);
    runtime.block_on(running.stop());
}

#[test]
fn the_certificate_panel_says_where_the_ca_is_and_installs_nothing() {
    let (tmp, mut s) = canned();
    // Without a directory (a scene, a test that names none) nothing on the disk is asked.
    s.menu = true;
    s.open_certificate();
    assert!(!s.menu);
    let panel = s.certificate.take().unwrap();
    assert_eq!((panel.path.as_deref(), panel.exists), (None, false));
    assert_eq!(panel.address, "http://geist.proxy/");
    assert_eq!(panel.install, "geist ca install");

    let dir = tmp.path().join("config");
    s.config_dir = Some(dir.clone());
    s.open_certificate();
    let panel = s.certificate.take().unwrap();
    assert_eq!((panel.path.clone(), panel.exists), (Some(dir.join("ca.pem")), false), "no proxy has made one yet");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.pem"), "-----BEGIN CERTIFICATE-----\n").unwrap();
    s.open_certificate();
    assert!(s.certificate.as_ref().unwrap().exists);
    // Looking is all it did.
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
}
