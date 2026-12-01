//! Sending from the window, against a proxy started here and a site that listens on
//! loopback: nothing leaves the machine, and nothing is kept outside a temporary directory.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use geist_core::upstream::UpstreamConfig;
use geist_core::{Config, Control, Limits, LocalTargets, Probe, Proxy, RunningProxy, marks};

use super::draft::{Body, Field, Identity};
use super::store::History;
use super::{Answer, AnswerState};
use crate::actions::Launched;
use crate::detail::Loaded;
use crate::viewers::Content;
use crate::window::{Origin, RunState, Screen, Tab, WinState};

/// A site on loopback: it keeps the head and the body of every request it gets, in the
/// order they arrive, and answers each with a small JSON body that says its path.
pub(crate) struct Site {
    pub(crate) addr: SocketAddr,
    pub(crate) seen: Arc<Mutex<Vec<(String, Vec<u8>)>>>,
}

impl Site {
    pub(crate) fn start() -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut head = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if line == "\r\n" {
                            break;
                        }
                        head.push_str(&line);
                    }
                    let length = head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").and_then(|n| n.trim().parse::<usize>().ok())).unwrap_or(0);
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let path = head.split(' ').nth(1).unwrap_or_default().to_string();
                    log.lock().unwrap().push((head, body));
                    let answer = format!("{{\"ok\":true,\"path\":\"{path}\"}}");
                    let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                });
            }
        });
        Site { addr, seen }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    pub(crate) fn heads(&self) -> Vec<String> {
        self.seen.lock().unwrap().iter().map(|(head, _)| head.clone()).collect()
    }
}

pub(crate) fn config(dir: &Path) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        socks: None,
        ca_dir: dir.join("ca"),
        session_dir: dir.join("session"),
        upstream: UpstreamConfig::default(),
        passthrough: Vec::new(),
        focus: Vec::new(),
        probe: Probe::Off,
        control: Control::At(dir.join("c.sock")),
        limits: Limits::default(),
        local_targets: LocalTargets::default(),
        api: None,
        bridge: None,
        rules: None,
        breakpoint_timeout: None,
        wireguard: None,
        quic: geist_core::QuicConfig::default(),
        auto_save: Default::default(),
        mirror: None,
        reverse: Vec::new(),
        forward: Vec::new(),
        allow: Vec::new(),
    }
}

/// A proxy on loopback and the window attached to it; the window's files in `tmp`.
struct Bench {
    tmp: tempfile::TempDir,
    runtime: tokio::runtime::Runtime,
    running: RunningProxy,
    site: Site,
    s: WinState,
}

fn bench() -> Bench {
    let tmp = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(Proxy::start(config(tmp.path()))).unwrap();
    let mut s = WinState::attached(&tmp.path().join("c.sock"), || {}).unwrap();
    s.compose.dir = Some(tmp.path().join("config"));
    Bench { tmp, runtime, running, site: Site::start(), s }
}

/// Takes what the feed and the workers have, as the window does at the start of a frame,
/// until `done`.
pub(crate) fn pump_until(s: &mut WinState, what: &str, done: impl Fn(&WinState) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done(s) {
        s.pump();
        assert!(Instant::now() < deadline, "waited in vain for {what}: answer {:?}, notice {:?}, status {:?}, selected {:?}", answer(s), s.compose.notice, s.status.error, s.selection());
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn answer(s: &WinState) -> Option<&Answer> {
    s.compose.current().and_then(|open| open.answer.as_ref())
}

fn begun(s: &WinState) -> Option<u64> {
    match answer(s)?.state {
        AnswerState::Begun(seq) => Some(seq),
        _ => None,
    }
}

fn ended(s: &WinState, seq: u64) -> bool {
    s.model.entry(seq).is_some_and(|entry| !entry.in_flight)
}

fn line(s: &WinState) -> (String, bool) {
    s.answer_line(s.compose.current().unwrap()).unwrap()
}

/// A GET of `url` in a new draft, sent and waited for. Returns the exchange it made.
pub(crate) fn get(s: &mut WinState, url: &str) -> u64 {
    let open = s.compose.new_draft();
    open.draft.set_url(url);
    open.draft.headers = vec![Field::new("X-Demo", "1"), Field::new("accept", "*/*")];
    open.refresh();
    s.send_draft();
    pump_until(s, "the answer", |s| begun(s).is_some_and(|seq| ended(s, seq)));
    begun(s).unwrap()
}

#[test]
fn send_makes_a_recorded_exchange_and_the_tab_shows_its_answer() {
    let Bench { tmp, runtime, running, site, mut s } = bench();
    let open = s.compose.new_draft();
    open.draft.method = "POST".into();
    open.draft.set_url(&site.url("/api/cart?x=1"));
    open.draft.headers = vec![Field::new("X-Zulu", "1"), Field::new("Content-Type", "application/json"), Field { on: false, name: "Cookie".into(), value: "session=demo-0000".into() }, Field::new("accept", "*/*")];
    open.draft.body = Body::Text("{\"listing_id\":\"l1\"}".into());
    open.refresh();
    let id = open.draft.id;

    s.send_draft();
    // The window did not wait: the question is with a worker, and the pane says so.
    assert_eq!(answer(&s).map(|a| a.state.clone()), Some(AnswerState::Sending));
    assert_eq!(line(&s), ("Sending…".to_string(), false));
    assert!(s.answer_in_flight());
    // A second press while the first is on its way sends nothing more.
    s.send_draft();
    pump_until(&mut s, "the exchange to begin and end", |s| begun(s).is_some_and(|seq| ended(s, seq)));
    let seq = begun(&s).unwrap();

    // An ordinary exchange of the session: in the list, made by `compose`.
    let entry = s.model.entry(seq).unwrap();
    assert_eq!((entry.client.as_str(), entry.method.as_str(), entry.status, entry.url.as_str()), ("compose", "POST", Some(200), site.url("/api/cart?x=1").as_str()));
    assert_eq!(running.session().count(), 1, "one press, one request");
    // The site got what the draft showed: the lines that are on, in their order, the body.
    let seen = site.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let (head, body) = &seen[0];
    let names: Vec<&str> = head.lines().skip(1).map(|line| line.split(':').next().unwrap()).collect();
    assert!(head.starts_with("POST /api/cart?x=1 HTTP/1.1\r\n"), "{head}");
    assert_eq!(names[..3], ["X-Zulu", "Content-Type", "accept"], "{head}");
    assert!(!head.to_ascii_lowercase().contains("cookie"), "a line that is switched off was sent: {head}");
    assert_eq!(body, b"{\"listing_id\":\"l1\"}");

    // The answer pane: how it went, and the same viewers as the list's detail pane.
    let (said, wrong) = line(&s);
    assert!(said.starts_with("200 · ") && said.contains("h1") && !wrong, "{said}");
    assert!(!s.answer_in_flight());
    let open = s.compose.current().unwrap();
    assert_eq!((open.draft.id, open.answer.as_ref().unwrap().session.as_path()), (id, s.model.dir()));
    let Loaded::Ready(page) = open.pane.page(s.model.dir(), seq, None, Tab::Response) else { panic!("the answer's page is not there") };
    let shown = match &page.content {
        Content::Text(text) | Content::Head(text) => text.clone(),
        other => panic!("{other:?}"),
    };
    assert!(shown.contains("\"ok\"") && shown.contains("/api/cart?x=1"), "{shown}");

    // The history has it, with the exchange it made; and, once it ended, how it ended.
    s.pump();
    let sent = &s.compose.history.sent;
    assert_eq!((sent.len(), sent[0].seq, sent[0].session.as_path(), sent[0].status), (1, seq, s.model.dir(), Some(200)));
    assert_eq!(sent[0].draft, s.compose.current().unwrap().draft);
    // Kept where the window was told to keep its files, and nowhere else.
    assert_eq!(History::load(&tmp.path().join("config")).0, s.compose.history);

    // "Show in Traffic".
    s.screen = Screen::Compose;
    s.show_in_traffic(seq);
    assert_eq!((s.screen, s.selected), (Screen::Traffic, Some(seq)));

    // Out of the history again: a new draft that shows the answer of then.
    s.compose.open_sent(0);
    assert_eq!(s.compose.open.len(), 2);
    assert_eq!(begun(&s), Some(seq));
    assert!(line(&s).0.starts_with("200"));

    // "Edit in Compose" on the recorded exchange: the same request, as that exchange's client.
    s.edit_in_compose(seq);
    let made = &s.compose.current().unwrap().draft;
    assert_eq!((made.method.as_str(), made.url.as_str(), &made.body, made.from_seq, made.from_session.as_deref()), ("POST", site.url("/api/cart?x=1").as_str(), &Body::Text("{\"listing_id\":\"l1\"}".into()), Some(seq), Some(s.model.dir())));
    assert_eq!(made.wire_identity(s.model.dir()), (None, Some(seq), None));
    assert_eq!(s.screen, Screen::Compose);
    s.send_draft();
    pump_until(&mut s, "the edited one", |s| begun(s).is_some_and(|new| new != seq && ended(s, new)));
    assert_eq!(site.heads().len(), 2);
    assert_eq!(site.heads()[1].lines().next(), Some("POST /api/cart?x=1 HTTP/1.1"));

    drop(s);
    runtime.block_on(running.stop());
}

#[test]
fn repeat_from_traffic_selects_the_new_entry() {
    let Bench { tmp: _tmp, runtime, running, site, mut s } = bench();
    let first = get(&mut s, &site.url("/listings?sort=price"));
    s.screen = Screen::Traffic;
    s.select(Some(first));

    s.repeat_selected();
    assert_eq!(s.selected, Some(first), "nothing is waited for");
    pump_until(&mut s, "the repeat to be selected", |s| s.selected.is_some_and(|seq| seq != first));
    let new = s.selected.unwrap();
    pump_until(&mut s, "the repeat to end", |s| ended(s, new));
    let entry = s.model.entry(new).unwrap();
    assert_eq!((entry.client.as_str(), entry.status, entry.url.as_str()), ("repeat", Some(200), site.url("/listings?sort=price").as_str()));
    assert_eq!((s.selection(), marks::read(s.model.dir()).unwrap().selection), (vec![new], vec![new]), "selected as a press on its row would select it");
    assert!(s.reveal, "and scrolled into sight");
    assert_eq!(s.status.error, "");
    // The site got the same request twice.
    let heads = site.heads();
    assert_eq!(heads.len(), 2);
    assert_eq!(heads[0], heads[1]);
    assert_eq!(running.session().count(), 2);

    // What cannot be repeated says why, in the proxy's words, and changes nothing.
    s.repeat(vec![999], 1, 1, 0);
    pump_until(&mut s, "the refusal", |s| !s.status.error.is_empty());
    assert!(s.status.error.contains("no exchange 999"), "{}", s.status.error);
    assert_eq!((s.selected, running.session().count()), (Some(new), 2));

    // "Repeat…": three times.
    s.repeat(vec![first], 3, 2, 1);
    // Selected once they have begun; counted by the session once they have ended.
    pump_until(&mut s, "three more", |s| s.selection().len() == 3 && s.selection().iter().all(|seq| ended(s, *seq)));
    pump_until(&mut s, "the session to have counted them", |_| running.session().count() == 5);
    assert_eq!(running.session().count(), 5);
    assert_eq!(s.status.error, "");

    drop(s);
    runtime.block_on(running.stop());
}

#[test]
fn repeat_of_several_rows_keeps_their_order() {
    let Bench { tmp: _tmp, runtime, running, site, mut s } = bench();
    let a = get(&mut s, &site.url("/a"));
    let b = get(&mut s, &site.url("/b"));
    let c = get(&mut s, &site.url("/c"));
    assert_eq!((a, b, c), (1, 2, 3));
    // Selected in another order than they were recorded in.
    s.select(Some(c));
    s.toggle_selected(a);
    s.toggle_selected(b);
    assert_eq!((s.selected, s.selection()), (Some(c), vec![a, b, c]));
    s.toggle_selected(b);
    assert_eq!(s.selection(), [a, c]);
    s.select_through(a);
    assert_eq!((s.selected, s.selection()), (Some(c), vec![a, b, c]), "shift: everything between");
    assert_eq!(marks::read(s.model.dir()).unwrap().selection, [a, b, c]);

    s.repeat_selected();
    pump_until(&mut s, "the three repeats", |s| s.selection() == [4, 5, 6]);
    pump_until(&mut s, "their ends", |s| (4..=6).all(|seq| ended(s, seq)));
    // In the order of the recording, whatever the order of the presses.
    let paths: Vec<&str> = (4..=6).map(|seq| s.model.entry(seq).unwrap().path.as_str()).collect();
    assert_eq!(paths, ["/a", "/b", "/c"]);
    assert_eq!(s.selected, Some(4), "the detail pane shows the first of them");
    assert!((4..=6).all(|seq| s.model.entry(seq).unwrap().client == "repeat"));
    assert_eq!(site.heads().len(), 6);

    drop(s);
    runtime.block_on(running.stop());
}

#[test]
fn a_send_that_fails_shows_the_proxys_error_in_the_answer_pane() {
    let Bench { tmp, runtime, running, site, mut s } = bench();
    // Nobody listens there: the exchange is begun, recorded, and fails.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let open = s.compose.new_draft();
    open.draft.set_url(&format!("http://{closed}/nobody"));
    open.refresh();
    s.send_draft();
    pump_until(&mut s, "the failure", |s| begun(s).is_some_and(|seq| ended(s, seq)));
    let seq = begun(&s).unwrap();
    let (said, wrong) = line(&s);
    assert!(wrong && said.starts_with("failed: "), "{said}");
    assert_eq!(said, crate::window::summary(s.model.entry(seq).unwrap(), false), "what the list says of it");
    s.pump();
    assert_eq!(s.compose.history.sent[0].status, Some(0), "the history knows it got no answer");

    // What the proxy refuses is not sent at all, and the pane says why in its words.
    let refused = |s: &mut WinState, change: &dyn Fn(&mut super::draft::Draft)| {
        let exchanges = running.session().count();
        let open = s.compose.new_draft();
        open.draft.set_url(&site.url("/x"));
        change(&mut open.draft);
        open.refresh();
        s.send_draft();
        pump_until(s, "the refusal", |s| matches!(answer(s).map(|a| &a.state), Some(AnswerState::Refused(_))));
        assert_eq!(running.session().count(), exchanges, "something was sent");
        let (said, wrong) = line(s);
        assert!(wrong);
        said
    };
    let said = refused(&mut s, &|draft| draft.identity = Identity::Profile("netscape_4".into()));
    assert!(said.contains("unknown profile \"netscape_4\""), "{said}");
    let said = refused(&mut s, &|draft| draft.identity = Identity::MirrorOf(77));
    assert!(said.contains("no connection 77"), "{said}");
    let said = refused(&mut s, &|draft| draft.set_url("ftp://files.example.com/a"));
    assert!(said.contains("cannot be requested"), "{said}");
    let said = refused(&mut s, &|draft| {
        draft.body = Body::Text("hello".into());
        draft.headers = vec![Field::new("Content-Length", "999")];
        draft.content_length_typed = true;
    });
    assert!(said.contains("content-length says 999"), "{said}");
    // What the window itself can tell is not asked of the proxy.
    let said = refused(&mut s, &|draft| draft.body = Body::File(tmp.path().join("not-there.bin")));
    assert!(said.contains("cannot be read"), "{said}");
    assert_eq!(site.heads().len(), 0);
    assert_eq!(s.compose.history.sent.len(), 1, "only what was sent is history");

    // Recording is off: the proxy says so, and what to do.
    s.toggle_recording();
    pump_until(&mut s, "the pause", |s| s.run_state() == RunState::Paused);
    let said = refused(&mut s, &|_| {});
    assert!(said.contains("recording is off"), "{said}");
    s.toggle_recording();
    pump_until(&mut s, "the end of the pause", |s| s.run_state() == RunState::Recording);

    // The proxy is gone and the window cannot get another: it says that.
    drop(s);
    runtime.block_on(running.stop());
    let read_only = tmp.path().join("read-only");
    crate::demo::canned(&read_only).unwrap();
    let mut read = WinState::of_session(&read_only).unwrap();
    read.compose.new_draft().draft.set_url("https://shop.example.com/");
    read.send_draft();
    let (said, wrong) = line(&read);
    assert!(wrong && said.contains("No proxy is running"), "{said}");
    read.select(Some(1));
    read.repeat_selected();
    assert!(read.status.error.contains("no proxy is running"), "{}", read.status.error);
}

#[test]
fn without_a_proxy_send_gets_one_first_and_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let site = Site::start();
    let read_only = tmp.path().join("read-only");
    crate::demo::canned(&read_only).unwrap();
    let mut s = WinState::of_session(&read_only).unwrap();
    assert_eq!(s.run_state(), RunState::ReadOnly);
    // What the real window does with the real directories, with a temporary one here.
    let dir = tmp.path().join("own");
    s.launcher = Some(Arc::new(move || {
        std::fs::create_dir_all(&dir)?;
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let running = runtime.block_on(Proxy::start(config(&dir)))?;
        Ok(Launched::Own(running, runtime))
    }));

    let open = s.compose.new_draft();
    open.draft.set_url(&site.url("/from-nothing"));
    open.refresh();
    s.send_draft();
    assert_eq!(answer(&s).map(|a| a.state.clone()), Some(AnswerState::Sending));
    pump_until(&mut s, "a proxy and the answer", |s| begun(s).is_some_and(|seq| ended(s, seq)));
    assert_eq!((s.status.origin, s.run_state()), (Origin::Own, RunState::Recording));
    assert_eq!(s.model.dir(), tmp.path().join("own/session"));
    assert!(s.compose.notice.contains("Started a proxy on 127.0.0.1:"), "{}", s.compose.notice);
    assert!(line(&s).0.starts_with("200"));
    assert_eq!(site.heads().len(), 1);

    // A repeat out of a session that is only read: the same, and the request is composed
    // again from its record, since the new proxy never recorded it.
    let mut s2 = WinState::of_session(&read_only).unwrap();
    let dir = tmp.path().join("own2");
    let target = site.url("/again");
    std::fs::write(
        read_only.join("raw/000009.json"),
        std::fs::read_to_string(read_only.join("raw/000009.json")).unwrap().replace("http://api.example.org/v1/status", &target),
    )
    .unwrap();
    s2.launcher = Some(Arc::new(move || {
        std::fs::create_dir_all(&dir)?;
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let running = runtime.block_on(Proxy::start(config(&dir)))?;
        Ok(Launched::Own(running, runtime))
    }));
    s2.select(Some(9));
    s2.repeat_selected();
    pump_until(&mut s2, "the repeat in a new session", |s| s.selected == Some(1) && ended(s, 1));
    let entry = s2.model.entry(1).unwrap();
    assert_eq!((entry.client.as_str(), entry.path.as_str(), entry.status), ("compose", "/again", Some(200)));
    assert_eq!(site.heads()[1].lines().next(), Some("GET /again HTTP/1.1"));
    assert!(site.heads()[1].contains("User-Agent: curl/8.7.1\r\n"), "the recorded lines, as recorded: {}", site.heads()[1]);
}

/// "Repeat…" of a session that is only read: the window gets a proxy and sends the
/// requests itself. The numbers of the dialog count there as they do when the proxy
/// repeats: how many at once, how long between two.
#[test]
fn a_repeat_without_a_proxy_is_paced_as_the_dialog_says() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // A site that takes 250 ms to answer and notes when each request came and how many
    // were open at that moment.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let began = Instant::now();
    let arrivals = Arc::new(Mutex::new(Vec::<u128>::new()));
    let (open, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    {
        let (arrivals, open, most) = (arrivals.clone(), open.clone(), most.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let (arrivals, open, most) = (arrivals.clone(), open.clone(), most.clone());
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if line == "\r\n" {
                            break;
                        }
                    }
                    arrivals.lock().unwrap().push(began.elapsed().as_millis());
                    most.fetch_max(open.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(250));
                    open.fetch_sub(1, Ordering::SeqCst);
                    let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                });
            }
        });
    }
    // The canned session, with one of its requests pointed at that site.
    let tmp = tempfile::tempdir().unwrap();
    let read_only = tmp.path().join("read-only");
    crate::demo::canned(&read_only).unwrap();
    let seq = (1..=20u64)
        .find(|seq| std::fs::read_to_string(read_only.join(format!("raw/{seq:06}.json"))).is_ok_and(|raw| raw.contains("http://api.example.org/v1/status")))
        .expect("the canned session has no plain request to api.example.org");
    let record = read_only.join(format!("raw/{seq:06}.json"));
    std::fs::write(&record, std::fs::read_to_string(&record).unwrap().replace("http://api.example.org/v1/status", &format!("http://{addr}/again"))).unwrap();

    let gaps_and_most = |count: u32, concurrency: u32, delay_ms: u64| {
        arrivals.lock().unwrap().clear();
        most.store(0, Ordering::SeqCst);
        let mut s = WinState::of_session(&read_only).unwrap();
        let dir = tmp.path().join(format!("own-{concurrency}-{delay_ms}"));
        s.launcher = Some(Arc::new(move || {
            std::fs::create_dir_all(&dir)?;
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
            let running = runtime.block_on(Proxy::start(config(&dir)))?;
            Ok(Launched::Own(running, runtime))
        }));
        s.repeat(vec![seq], count, concurrency, delay_ms);
        let deadline = Instant::now() + Duration::from_secs(30);
        while !(s.status.origin == Origin::Own && (1..=u64::from(count)).all(|seq| ended(&s, seq))) {
            s.pump();
            assert!(Instant::now() < deadline, "waited in vain for the repeat: {:?} {:?}", s.status.error, s.status.notice);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(s.status.error, "");
        // What goes out is not the recorded client's request any more, and that is said.
        assert!(s.status.notice.contains("composed request") && s.status.notice.contains("not with the identity of the client that was recorded"), "{}", s.status.notice);
        assert!(s.status.notice.contains(&format!("The {count} requests are")), "{}", s.status.notice);
        let arrivals = arrivals.lock().unwrap().clone();
        assert_eq!(arrivals.len(), count as usize);
        let gaps: Vec<u128> = arrivals.windows(2).map(|pair| pair[1] - pair[0]).collect();
        (gaps, most.load(Ordering::SeqCst))
    };

    // Five, one at a time: each waits for the answer to the one before (250 ms).
    let (gaps, at_once) = gaps_and_most(5, 1, 0);
    assert_eq!(at_once, 1, "\"at once: 1\", and {at_once} were open together (gaps {gaps:?} ms)");
    assert!(gaps.iter().all(|gap| *gap >= 240), "{gaps:?}");
    // Five, all at once if need be, 150 ms between two starts.
    let (gaps, at_once) = gaps_and_most(5, 5, 150);
    assert!(gaps.iter().all(|gap| *gap >= 140), "\"delay: 150 ms\", and the requests came {gaps:?} ms apart");
    assert!(at_once >= 2, "they overlap: {at_once}");
    // Six, two at a time, no delay.
    let (gaps, at_once) = gaps_and_most(6, 2, 0);
    assert_eq!(at_once, 2, "{gaps:?}");
}

// ── Through the Chrome extension ────────────────────────────────────────────────────────────

/// What stands in for the extension: a WebSocket client that pairs with the proxy's
/// bridge and answers every command with what `answer` makes of it. No browser anywhere.
struct FakeExtension {
    /// The commands it was sent, in order.
    commands: Arc<Mutex<Vec<serde_json::Value>>>,
}

fn ws_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x81];
    match payload.len() {
        n if n < 126 => out.push(0x80 | n as u8),
        n if n < 65536 => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(payload);
    out
}

fn ws_read(reader: &mut impl Read) -> Option<serde_json::Value> {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).ok()?;
    let len = match head[1] & 0x7f {
        126 => {
            let mut len = [0u8; 2];
            reader.read_exact(&mut len).ok()?;
            u64::from(u16::from_be_bytes(len))
        }
        127 => {
            let mut len = [0u8; 8];
            reader.read_exact(&mut len).ok()?;
            u64::from_be_bytes(len)
        }
        n => u64::from(n),
    };
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload).ok()?;
    (head[0] & 0x0f == 1).then(|| serde_json::from_slice(&payload).ok())?
}

impl FakeExtension {
    fn pair(bridge: SocketAddr, config_dir: &Path, answer: impl Fn(&serde_json::Value) -> serde_json::Value + Send + 'static) -> FakeExtension {
        use geist_core::bridge;
        let token = std::fs::read_to_string(bridge::token_path(config_dir)).unwrap().trim().to_string();
        let mut stream = std::net::TcpStream::connect(bridge).unwrap();
        write!(stream, "GET /bridge HTTP/1.1\r\nHost: {bridge}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: chrome-extension://abcdefghijklmnopabcdefghijklmnop\r\n\r\n").unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0, "the bridge hung up on the upgrade");
            if line == "\r\n" {
                break;
            }
        }
        // The bridge speaks first: the challenge the hello must cover.
        let challenge = ws_read(&mut reader).expect("no challenge")["challenge"].as_str().expect("the first message is the challenge").to_string();
        let nonce = format!("{:032x}", std::process::id() as u128 * 1_000_003 + bridge.port() as u128);
        let mac = bridge::proof(&token, "client", &[&challenge, &nonce, "window-test"]);
        let hello = serde_json::json!({"hello": 2, "nonce": nonce, "mac": mac, "profile": "window-test", "browser": "Chrome 149"});
        stream.write_all(&ws_frame(hello.to_string().as_bytes())).unwrap();
        assert_eq!(ws_read(&mut reader).expect("no welcome")["ok"], true);
        let commands = Arc::new(Mutex::new(Vec::new()));
        let log = commands.clone();
        std::thread::spawn(move || {
            while let Some(command) = ws_read(&mut reader) {
                let mut reply = answer(&command);
                reply["id"] = command["id"].clone();
                log.lock().unwrap().push(command);
                if stream.write_all(&ws_frame(reply.to_string().as_bytes())).is_err() {
                    return;
                }
            }
        });
        FakeExtension { commands }
    }

    fn commands(&self) -> Vec<serde_json::Value> {
        self.commands.lock().unwrap().clone()
    }
}

/// A bench whose proxy has a bridge.
fn bridged() -> Bench {
    let tmp = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let mut cfg = config(tmp.path());
    cfg.bridge = Some(geist_core::bridge::Options::at("127.0.0.1:0".parse().unwrap()));
    let running = runtime.block_on(Proxy::start(cfg)).unwrap();
    let mut s = WinState::attached(&tmp.path().join("c.sock"), || {}).unwrap();
    s.compose.dir = Some(tmp.path().join("config"));
    s.config_dir = Some(tmp.path().join("ca"));
    Bench { tmp, runtime, running, site: Site::start(), s }
}

#[test]
fn chrome_cannot_be_chosen_or_asked_while_no_extension_is_connected() {
    let Bench { tmp, runtime, running, site, mut s } = bridged();
    s.refresh_status();
    let bridge = s.status.bridge.clone().expect("the proxy has a bridge");
    assert_eq!((bridge.addr.as_str(), bridge.connected, bridge.browser), (running.bridge_addr().unwrap().to_string().as_str(), false, None));
    assert!(s.chrome_unavailable().unwrap().contains("No Chrome extension is connected"), "{:?}", s.chrome_unavailable());

    let open = s.compose.new_draft();
    open.draft.set_url(&site.url("/a"));
    open.draft.identity = Identity::Chrome;
    open.refresh();
    s.send_draft();
    pump_until(&mut s, "the refusal", |s| matches!(answer(s).map(|a| &a.state), Some(AnswerState::Refused(_))));
    assert_eq!(line(&s), ("no Chrome extension is connected".to_string(), true));
    assert!(site.heads().is_empty());

    s.use_chrome_cookies();
    pump_until(&mut s, "the cookies' refusal", |s| !s.compose.notice.is_empty());
    assert!(s.compose.notice.contains("no Chrome extension is connected"), "{}", s.compose.notice);

    // With one connected, the status says which browser, and Chrome can be chosen.
    let _ext = FakeExtension::pair(running.bridge_addr().unwrap(), &tmp.path().join("ca"), |_| serde_json::json!({"ok": false, "error": "not asked"}));
    s.refresh_status();
    let bridge = s.status.bridge.clone().unwrap();
    assert_eq!((bridge.connected, bridge.browser.as_deref()), (true, Some("Chrome 149")));
    assert_eq!(s.chrome_unavailable(), None);

    // A proxy without a bridge says how to get one.
    let Bench { runtime: other_runtime, running: other, mut s, .. } = bench();
    s.refresh_status();
    assert_eq!(s.status.bridge, None);
    assert!(s.chrome_unavailable().unwrap().contains("--bridge"), "{:?}", s.chrome_unavailable());
    other_runtime.block_on(other.stop());
    runtime.block_on(running.stop());
}

#[test]
fn use_chromes_cookies_fills_the_cookie_row_and_says_what_was_left_out() {
    let Bench { tmp, runtime, running, site: _site, mut s } = bridged();
    let ext = FakeExtension::pair(running.bridge_addr().unwrap(), &tmp.path().join("ca"), |command| {
        assert_eq!(command["cmd"], "cookies");
        serde_json::json!({
            "ok": true,
            "cookies": [{"name": "sid", "value": "abc"}, {"name": "theme", "value": "dark"}],
            "header": "sid=abc; theme=dark",
            "left_out": [{"name": "admin", "domain": "shop.example.com", "path": "/admin", "why": "its path /admin does not match /cart"}],
        })
    });
    let open = s.compose.new_draft();
    open.draft.set_url("https://shop.example.com/cart");
    open.draft.headers = vec![Field::new("Accept", "*/*"), Field::new("Cookie", "stale=1")];
    open.refresh();
    s.use_chrome_cookies();
    pump_until(&mut s, "Chrome's cookies", |s| !s.compose.notice.is_empty());
    let open = s.compose.current().unwrap();
    assert_eq!(open.draft.headers, vec![Field::new("Accept", "*/*"), Field::new("Cookie", "sid=abc; theme=dark")]);
    assert_eq!(open.edits.headers[1].value.text, "sid=abc; theme=dark", "the field shows what the draft holds");
    assert_eq!(s.compose.notice, "Cookie holds the 2 cookies Chrome would send to this URL. Left out: admin (its path /admin does not match /cart).");
    assert_eq!(ext.commands()[0]["url"], "https://shop.example.com/cart");
    // The cookies went into the draft and nowhere else: the session holds none of them.
    let index = std::fs::read_to_string(running.session().dir().join("index.jsonl")).unwrap();
    assert!(!index.contains("sid=abc"));
    runtime.block_on(running.stop());
}

/// Chrome's cookies are for the URL they were asked for: when the draft's URL has gone to
/// another site before they came (an answer may take seconds), they are not put in, and
/// the notice says why; the same site with another path still takes them.
#[test]
fn chromes_cookies_for_another_site_than_the_draft_now_names_are_dropped() {
    let Bench { tmp, runtime, running, site: _site, mut s } = bridged();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let _ext = FakeExtension::pair(running.bridge_addr().unwrap(), &tmp.path().join("ca"), move |_| {
        // Answered only when the test has changed the URL.
        let _ = wait.lock().unwrap().recv_timeout(std::time::Duration::from_secs(10));
        serde_json::json!({"ok": true, "cookies": [{"name": "sid", "value": "for-a"}], "header": "sid=for-a", "left_out": []})
    });
    let open = s.compose.new_draft();
    open.draft.set_url("https://a.example.com/account");
    open.draft.headers = vec![Field::new("Accept", "*/*")];
    open.refresh();
    s.use_chrome_cookies();
    let open = s.compose.current_mut().unwrap();
    open.draft.set_url("https://b.example.com/account");
    open.refresh();
    go.send(()).unwrap();
    pump_until(&mut s, "Chrome's cookies", |s| !s.compose.notice.is_empty());
    let open = s.compose.current().unwrap();
    assert_eq!(open.draft.headers, vec![Field::new("Accept", "*/*")], "cookies of a.example.com went into a request for b.example.com");
    assert!(s.compose.notice.contains("https://a.example.com/account") && s.compose.notice.contains("not put in"), "{}", s.compose.notice);

    // Another path of the same site: they are that site's, and go in.
    s.compose.notice.clear();
    s.use_chrome_cookies();
    let open = s.compose.current_mut().unwrap();
    open.draft.set_url("https://b.example.com/other");
    open.refresh();
    go.send(()).unwrap();
    pump_until(&mut s, "Chrome's cookies", |s| !s.compose.notice.is_empty());
    assert_eq!(s.compose.current().unwrap().draft.headers, vec![Field::new("Accept", "*/*"), Field::new("Cookie", "sid=for-a")], "{}", s.compose.notice);
    runtime.block_on(running.stop());
}

#[test]
fn a_draft_sent_through_chrome_follows_the_exchange_the_proxy_recorded() {
    let Bench { tmp, runtime, running, site, mut s } = bridged();
    // As Chrome with the proxy switch on: the request goes through the proxy, with the marker.
    let proxy = running.http_addr();
    let ext = FakeExtension::pair(running.bridge_addr().unwrap(), &tmp.path().join("ca"), move |command| {
        let (url, marker) = (command["request"]["url"].as_str().unwrap(), command["marker"].as_str().unwrap());
        let host = url.split('/').nth(2).unwrap();
        let mut stream = std::net::TcpStream::connect(proxy).unwrap();
        write!(stream, "GET {url} HTTP/1.1\r\nHost: {host}\r\nX-Demo: 1\r\n{}: {marker}\r\nConnection: close\r\n\r\n", geist_core::bridge::MARKER_HEADER).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        serde_json::json!({"ok": true, "response": {"status": 200, "headers": [], "body_b64": "", "truncated": false}, "not_set": [{"name": "Cookie", "why": "Chrome sends the cookies it holds for the URL"}], "by_rule": [], "marker_sent": true})
    });
    let open = s.compose.new_draft();
    open.draft.set_url(&site.url("/through-chrome"));
    open.draft.headers = vec![Field::new("X-Demo", "1"), Field::new("Cookie", "mine=1")];
    open.draft.identity = Identity::Chrome;
    open.draft.proto = Some("h2".into());
    open.refresh();
    s.send_draft();
    pump_until(&mut s, "the recorded answer", |s| begun(s).is_some_and(|seq| ended(s, seq)));
    let seq = begun(&s).unwrap();
    assert_eq!(line(&s).0.split(' ').next(), Some("200"));
    let said = answer(&s).unwrap().said.clone().unwrap();
    assert!(said.contains("Sent by Chrome") && said.contains("Cookie (Chrome sends the cookies it holds for the URL)"), "{said}");
    // The extension was given the request as the draft has it; the site got it without the marker.
    assert_eq!(ext.commands()[0]["request"]["headers"], serde_json::json!([["X-Demo", "1"], ["Cookie", "mine=1"]]));
    assert!(site.heads()[0].contains("X-Demo: 1") && !site.heads()[0].to_ascii_lowercase().contains("x-geist"), "{}", site.heads()[0]);
    assert_eq!(s.compose.history.sent[0].seq, seq);
    runtime.block_on(running.stop());
}

#[test]
fn an_answer_chrome_got_past_the_proxy_is_shown_and_marked_as_not_recorded() {
    let Bench { tmp, runtime, running, site: _site, mut s } = bridged();
    let _ext = FakeExtension::pair(running.bridge_addr().unwrap(), &tmp.path().join("ca"), |_| {
        serde_json::json!({
            "ok": true,
            "response": {"status": 201, "status_text": "Created", "url": "https://shop.example.com/api/cart", "redirected": false, "headers": [["content-type", "application/json"]], "body_b64": "eyJvayI6dHJ1ZX0=", "truncated": false},
            "not_set": [], "by_rule": ["Origin"], "marker_sent": false,
        })
    });
    let open = s.compose.new_draft();
    open.draft.method = "POST".into();
    open.draft.set_url("https://shop.example.com/api/cart");
    open.draft.headers = vec![Field::new("Origin", "https://shop.example.com")];
    open.draft.body = Body::Text("{}".into());
    open.draft.identity = Identity::Chrome;
    open.refresh();
    s.send_draft();
    pump_until(&mut s, "Chrome's own account of the answer", |s| matches!(answer(s).map(|a| &a.state), Some(AnswerState::Direct(_))));
    let Some(AnswerState::Direct(direct)) = answer(&s).map(|a| a.state.clone()) else { unreachable!() };
    assert_eq!((direct.status, direct.body.as_slice()), (201, &b"{\"ok\":true}"[..]));
    assert_eq!(direct.headers, vec![("content-type".to_string(), "application/json".to_string())]);
    let (said, wrong) = line(&s);
    assert_eq!(said, "201 Created · 11 B · not recorded: Chrome is not going through the proxy");
    assert!(!wrong);
    assert!(!s.answer_in_flight());
    // Nothing was recorded, so nothing is in the history's list of exchanges.
    assert!(s.compose.history.sent.is_empty());
    assert_eq!(s.model.len(), 0);
    runtime.block_on(running.stop());
}

/// How the bridge stands is asked on a worker where the window must not wait (the panel,
/// the look every two seconds): what the proxy said last stands until it has answered
/// again, and a proxy that is bound and says nothing holds nothing up and has no bridge.
#[test]
fn asking_how_the_bridge_stands_does_not_wait_for_a_proxy_that_says_nothing() {
    let Bench { tmp, runtime, running, mut s, .. } = bridged();
    s.refresh_status();
    let known = s.status.bridge.clone().expect("the proxy has a bridge");
    s.refresh_status_soon();
    assert_eq!(s.status.bridge.as_ref(), Some(&known), "the bridge was forgotten while the proxy was being asked");
    let _ext = FakeExtension::pair(running.bridge_addr().unwrap(), &tmp.path().join("ca"), |_| serde_json::json!({"ok": false, "error": "not asked"}));
    s.refresh_status_soon();
    pump_until(&mut s, "the worker's answer", |s| s.status.bridge.as_ref().is_some_and(|bridge| bridge.connected));

    // From now on whoever connects there is not answered. (The window's feed keeps its connection.)
    let at = tmp.path().join("c.sock");
    std::fs::remove_file(&at).unwrap();
    let _deaf = std::os::unix::net::UnixListener::bind(&at).unwrap();
    let began = Instant::now();
    s.open_extension();
    let press = began.elapsed();
    assert!(press < Duration::from_millis(500), "opening the panel took {press:?}");
    assert!(s.extension.is_some() && s.status.bridge.is_some());
    pump_until(&mut s, "what came of asking for the status", |s| !s.status.error.is_empty());
    assert!(s.status.error.contains("did not answer within"), "{}", s.status.error);
    assert_eq!(s.status.bridge, None);
    assert!(began.elapsed() >= Duration::from_secs(2));
    drop(_deaf);
    runtime.block_on(running.stop());
}
