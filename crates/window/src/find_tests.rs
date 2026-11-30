//! Find, on sessions the core wrote into a temporary directory: the canned one of the
//! scenes, and one made here that has more to find than a search hands over.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use geist_core::http1::Header;
use geist_core::session::{ExchangeMeta, Outcome, Session};

use crate::demo;
use crate::find::{HIT_CAP, Hit, Place, Search, TEXT_HITS};

fn canned() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned(&dir).unwrap();
    (tmp, dir)
}

/// Everything a search finds, once it is through.
fn all(search: &mut Search) -> Vec<Hit> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut hits = Vec::new();
    loop {
        hits.extend(search.poll());
        if search.done() {
            return hits;
        }
        assert!(Instant::now() < deadline, "the search did not end");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn find(dir: &Path, needle: &str, case_sensitive: bool) -> Vec<Hit> {
    all(&mut Search::start(dir.to_path_buf(), needle.to_string(), case_sensitive, || {}))
}

fn places(hits: &[Hit]) -> Vec<(u64, Place)> {
    hits.iter().map(|hit| (hit.seq, hit.place)).collect()
}

#[test]
fn finds_in_url_headers_and_decoded_bodies() {
    let (_tmp, dir) = canned();

    // In the URL; and the request's `:path` line says the same.
    let hits = find(&dir, "checkout", false);
    let found = places(&hits);
    assert!(found.contains(&(7, Place::Url)) && found.contains(&(15, Place::Url)), "{found:?}");
    assert!(found.contains(&(7, Place::RequestHeader)), "{found:?}");
    assert!(found.iter().all(|(seq, _)| [7, 15].contains(seq)), "{found:?}");
    // The newest entry first.
    assert!(hits.windows(2).all(|pair| pair[0].seq >= pair[1].seq), "{found:?}");
    let url = hits.iter().find(|hit| *hit == &Hit { seq: 7, place: Place::Url, line: "https://shop.example.com/event/5521904/checkout".into(), message: None });
    assert!(url.is_some(), "{hits:?}");

    // A response header, with the line it is in.
    let hits = find(&dir, "seen_fees", false);
    assert_eq!(places(&hits), [(4, Place::ResponseHeader)]);
    assert_eq!(hits[0].line, "set-cookie: seen_fees=1; Max-Age=86400; Path=/api; SameSite=Lax");

    // A request header of the clients that speak HTTP/1.1 (the WebSocket's upgrade is one).
    let found = places(&find(&dir, "curl/8.7.1", false));
    assert_eq!(found, [(14, Place::RequestHeader), (11, Place::RequestHeader), (10, Place::RequestHeader), (9, Place::RequestHeader)]);

    // The body that was sent.
    let hits = find(&dir, "listing_id", false);
    assert_eq!(places(&hits), [(10, Place::RequestBody), (8, Place::RequestBody), (4, Place::RequestBody)]);
    assert!(hits[0].line.contains(r#""listing_id":"l1""#), "{}", hits[0].line);

    // The listings came gzipped: found in what they say, not in the bytes that were sent.
    let hits = find(&dir, r#"{"listings":[{"id":"l0""#, false);
    let found = places(&hits);
    assert!(found.contains(&(3, Place::ResponseBody)), "the gzipped body was not searched decoded: {found:?}");
    let listed = hits.iter().find(|hit| hit.seq == 3).unwrap();
    assert!(listed.line.contains(r#""id":"l0""#) && listed.line.len() <= 400, "a long line is cut around what was found: {}", listed.line.len());

    // A page that says it on every line (a thousand of them) is not a thousand hits.
    let hits = find(&dir, "Row 12, two seats", false);
    assert_eq!(places(&hits), vec![(1, Place::ResponseBody); TEXT_HITS]);
    assert_eq!(hits[0].line, r#"<li class="listing">Row 12, two seats</li>"#);

    // Whatever the case, unless asked otherwise.
    assert_eq!(places(&find(&dir, "SEEN_Fees", false)), [(4, Place::ResponseHeader)]);
    assert_eq!(find(&dir, "SEEN_Fees", true), []);
    assert_eq!(places(&find(&dir, "Max-Age", true)), [(4, Place::ResponseHeader)]);
    assert_eq!(find(&dir, "max-age", true), []);

    // A tunnel has a host and nothing else.
    assert_eq!(places(&find(&dir, "pinned.example", false)), [(13, Place::Url)]);
    // Nothing to find, and nothing to look for.
    assert_eq!(find(&dir, "no-such-thing-anywhere", false), []);
    assert_eq!(find(&dir, "", false), []);
    // A directory that is no session ends the search with nothing.
    assert_eq!(find(&dir.join("nowhere"), "checkout", false), []);
}

#[test]
fn finds_in_websocket_messages() {
    let (_tmp, dir) = canned();
    let hits = find(&dir, "another buyer", false);
    assert_eq!(places(&hits), [(14, Place::WebSocket)]);
    assert_eq!(hits[0].message, Some(2), "the message's place in the list");
    assert!(hits[0].line.contains(r#""holder":"another buyer""#), "{}", hits[0].line);

    // One hit for each message that has it, in the order they passed.
    let hits = find(&dir, "\"channel\":\"listings\"", false);
    assert_eq!(hits.iter().map(|hit| (hit.seq, hit.place, hit.message)).collect::<Vec<_>>(), [
        (14, Place::WebSocket, Some(0)),
        (14, Place::WebSocket, Some(1)),
        (14, Place::WebSocket, Some(7)),
    ]);
    // The upgrade itself is an exchange like any other.
    assert!(places(&find(&dir, "room=5521904", false)).contains(&(14, Place::Url)));
}

/// A session of `exchanges` exchanges, each with `lines` request headers that hold `needle`.
fn session_full_of(dir: &Path, exchanges: usize, lines: usize, needle: &str) {
    let session = Session::create(dir).unwrap();
    for n in 0..exchanges {
        let mut headers = vec![Header::new("Host", b"many.example.com")];
        headers.extend((0..lines).map(|line| Header::new(format!("X-Line-{line}").as_str(), format!("{needle} {n}/{line}").as_bytes())));
        let mut x = session
            .begin(ExchangeMeta {
                client: "127.0.0.1:50000".into(),
                host: "many.example.com".into(),
                method: "GET".into(),
                url: format!("http://many.example.com/{n}"),
                proto: "HTTP/1.1".into(),
                upstream: "plain".into(),
                req_headers: headers,
                req_headers_normalised: false,
                req_head_raw: None,
                conn: None,
                stream: None,
            })
            .unwrap();
        x.response_head(200, vec![Header::new("content-type", b"text/plain")]);
        x.response_body(b"nothing to see\n").unwrap();
        x.finish(Outcome::Complete).unwrap();
    }
}

#[test]
fn a_search_can_be_cancelled_and_a_new_one_started() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    session_full_of(&dir, 60, 30, "needle");
    // A session with much to go through and nothing to find in it: a search of it ends
    // early only when it is told to. (One that finds something also ends when nobody takes
    // what it found, which says nothing about cancelling.)
    const MANY: usize = 1500;
    let long = tmp.path().join("long");
    session_full_of(&long, MANY, 1, "hay");

    let woken = Arc::new(AtomicUsize::new(0));
    let count = woken.clone();
    let mut first = Search::start(long, "nothing-like-it".into(), false, move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while first.examined() == 0 {
        assert!(Instant::now() < deadline, "the search never began");
        std::thread::yield_now();
    }
    assert!(!first.done(), "a search that has just begun has something to do");
    first.cancel();
    let at_cancel = first.examined();
    assert!(first.done(), "a cancelled search is over");
    assert_eq!(first.poll(), [], "and hands over nothing more");
    // Its thread ends by itself, soon, and says so by waking the window once: it had found
    // nothing to wake it for before.
    while woken.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the cancelled search goes on");
        std::thread::sleep(Duration::from_millis(2));
    }
    let examined = first.examined();
    assert!(at_cancel < MANY, "the search was through before it could be cancelled ({at_cancel} of {MANY}): the test needs a longer session");
    assert!(examined <= at_cancel + 1, "cancelled after {at_cancel} exchanges, and it went on to {examined} of {MANY}");

    // The next one finds what it looks for, and nothing of the first.
    let mut second = Search::start(dir.clone(), "needle 7/29".into(), false, || {});
    let hits = all(&mut second);
    assert_eq!(hits, [Hit { seq: 8, place: Place::RequestHeader, line: "X-Line-29: needle 7/29".into(), message: None }]);
    assert!(!second.capped());
    assert_eq!(first.poll(), []);

    // A search that is dropped is cancelled too; one that ran to its end woke the window.
    drop(second);
    let woken = Arc::new(AtomicUsize::new(0));
    let count = woken.clone();
    let mut third = Search::start(dir, "nothing-like-it".into(), true, move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(all(&mut third), []);
    assert!(woken.load(Ordering::SeqCst) >= 1, "the end of a search is something to be woken for");
}

#[test]
fn hits_stop_at_the_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    // 1,800 lines to find.
    session_full_of(&dir, 60, 30, "needle");
    let mut search = Search::start(dir, "needle".into(), true, || {});
    let hits = all(&mut search);
    assert_eq!(hits.len(), HIT_CAP);
    assert_eq!(HIT_CAP, 1000);
    assert!(search.capped(), "the window says that there is more");
    // The newest first, each exchange's lines in their order: the cap cuts the oldest off.
    assert_eq!((hits[0].seq, hits[0].line.as_str()), (60, "X-Line-0: needle 59/0"));
    assert_eq!(hits[999].seq, 27);
    assert_eq!(search.poll(), []);
}
