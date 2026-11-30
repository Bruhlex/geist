//! Find: a search over everything a session recorded, without anything of the toolkit in
//! it.
//!
//! A [`Search`] looks for a piece of text in every exchange of a session directory: its
//! URL, the lines of its request and response heads, its two bodies with their
//! content-encoding undone (as the viewers show them), and the messages of its WebSocket.
//! It works on a thread of its own, the newest exchange first, and hands over what it finds
//! as it finds it ([`Search::poll`]), at most [`HIT_CAP`] hits and at most [`TEXT_HITS`]
//! lines of any one body. It reads the session's
//! files and nothing else, as `geist grep` does; a session that is still being
//! recorded is searched as it was when the search began.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};

use geist_core::http1::Header;
use geist_core::render;
use geist_core::session::{Session, SessionReader};

/// How many hits a search hands over at most.
pub const HIT_CAP: usize = 1000;

/// How much of a body is read, and how much of it is searched once it is decoded. What a
/// body has beyond that is not looked at.
pub const BODY_CAP: usize = 32 << 20;

/// How many lines of one body, or of one WebSocket message, are hits at most: a page that
/// says the word on every line is one place to look, not a thousand.
pub const TEXT_HITS: usize = 20;

/// How long the line of a hit is at most, in bytes: a body is often one line.
const LINE_CAP: usize = 240;

/// Where in an exchange something was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Url,
    RequestHeader,
    RequestBody,
    ResponseHeader,
    ResponseBody,
    WebSocket,
}

impl Place {
    /// What the list of hits calls it.
    pub fn title(self) -> &'static str {
        match self {
            Place::Url => "URL",
            Place::RequestHeader => "Request header",
            Place::RequestBody => "Request body",
            Place::ResponseHeader => "Response header",
            Place::ResponseBody => "Response body",
            Place::WebSocket => "WebSocket",
        }
    }
}

/// One place where the text was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub seq: u64,
    pub place: Place,
    /// The line it is in: the URL, the header line, the line of the body or of the message,
    /// cut to what stands around the hit when it is long.
    pub line: String,
    /// For a hit in a WebSocket: the message's place in the exchange's list of messages.
    pub message: Option<usize>,
}

/// A search that is running, or has run.
pub struct Search {
    hits: Option<Receiver<Hit>>,
    cancelled: Arc<AtomicBool>,
    capped: Arc<AtomicBool>,
    /// How many exchanges the thread has gone through: what a test sees the search by.
    #[cfg_attr(not(test), allow(dead_code))]
    examined: Arc<AtomicUsize>,
    done: bool,
}

impl Search {
    /// Starts looking for `needle` in the session in `dir`. `waker` is called, from the
    /// search's thread, whenever [`Search::poll`] has something new and when the search
    /// has ended. Nothing is looked for with an empty needle.
    pub fn start(dir: PathBuf, needle: String, case_sensitive: bool, waker: impl Fn() + Send + 'static) -> Search {
        let (send, hits) = channel();
        let (cancelled, capped) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let examined = Arc::new(AtomicUsize::new(0));
        let mut search = Search { hits: Some(hits), cancelled: cancelled.clone(), capped: capped.clone(), examined: examined.clone(), done: false };
        if needle.is_empty() {
            search.hits = None;
            search.done = true;
            return search;
        }
        let worker = std::thread::Builder::new().name("geist-find".into()).spawn(move || {
            let mut out = Out { send, cancelled, capped, examined, sent: 0 };
            let needle = Needle::new(&needle, case_sensitive);
            run(&dir, &needle, &mut out, &waker);
            // The channel closes before the window is woken: it then finds the search over.
            drop(out);
            waker();
        });
        if worker.is_err() {
            // No thread to be had: nothing is found, and the search is over.
            search.hits = None;
            search.done = true;
        }
        search
    }

    /// What was found since the last call, in the order it was found.
    pub fn poll(&mut self) -> Vec<Hit> {
        let mut found = Vec::new();
        let Some(hits) = &self.hits else { return found };
        loop {
            match hits.try_recv() {
                Ok(hit) => found.push(hit),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.hits = None;
                    self.done = true;
                    break;
                }
            }
        }
        found
    }

    /// The search is over and [`Search::poll`] has handed over everything it found.
    pub fn done(&self) -> bool {
        self.done
    }

    /// There was more to find than [`HIT_CAP`] hits.
    pub fn capped(&self) -> bool {
        self.capped.load(Ordering::Relaxed)
    }

    /// How many exchanges it has gone through so far.
    #[cfg(test)]
    pub fn examined(&self) -> usize {
        self.examined.load(Ordering::Relaxed)
    }

    /// Ends the search. What it had found and not handed over yet is dropped.
    pub fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.hits = None;
        self.done = true;
    }
}

impl Drop for Search {
    /// A search nobody listens to any more ends by itself.
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
}

/// The thread's end of a search.
struct Out {
    send: Sender<Hit>,
    cancelled: Arc<AtomicBool>,
    capped: Arc<AtomicBool>,
    examined: Arc<AtomicUsize>,
    sent: usize,
}

impl Out {
    /// Whether anybody still listens.
    fn open(&self) -> bool {
        !self.cancelled.load(Ordering::Relaxed)
    }

    /// Hands a hit over. False when the search is to end: enough was found, or nobody
    /// listens.
    fn hit(&mut self, seq: u64, place: Place, line: String, message: Option<usize>) -> bool {
        if self.cancelled.load(Ordering::Relaxed) {
            return false;
        }
        if self.sent >= HIT_CAP {
            self.capped.store(true, Ordering::Relaxed);
            return false;
        }
        self.sent += 1;
        self.send.send(Hit { seq, place, line, message }).is_ok()
    }
}

/// What is looked for.
struct Needle {
    /// In lower case (of ASCII letters) unless the case counts.
    text: String,
    case_sensitive: bool,
}

impl Needle {
    fn new(text: &str, case_sensitive: bool) -> Needle {
        Needle { text: if case_sensitive { text.to_string() } else { text.to_ascii_lowercase() }, case_sensitive }
    }

    /// Where in `hay` the needle is first found, from `from` on.
    ///
    /// Only ASCII letters are folded: that keeps every byte of `hay` where it is, so a
    /// place in the folded text is the same place in the text as written.
    fn find(&self, hay: &str, folded: &str, from: usize) -> Option<usize> {
        let searched = if self.case_sensitive { hay } else { folded };
        searched.get(from..)?.find(&self.text).map(|at| at + from)
    }

    /// Whether a short text (a URL, a header line) holds the needle.
    fn is_in(&self, hay: &str) -> bool {
        if self.case_sensitive { hay.contains(&self.text) } else { hay.to_ascii_lowercase().contains(&self.text) }
    }
}

/// The line of `text` that the hit at `at..at + len` is in, cut to [`LINE_CAP`] bytes around
/// the hit when it is longer, with `…` where it was cut.
fn line_around(text: &str, at: usize, len: usize) -> String {
    let start = text[..at].rfind('\n').map_or(0, |nl| nl + 1);
    let end = text[at..].find('\n').map_or(text.len(), |nl| at + nl);
    let line = text[start..end].trim_end_matches('\r');
    if line.len() <= LINE_CAP {
        return line.trim().to_string();
    }
    // A third of the room before the hit, the rest from it on.
    let (hit, room) = (at - start, LINE_CAP.saturating_sub(len.min(LINE_CAP)));
    let mut from = hit.saturating_sub(room / 3);
    while !line.is_char_boundary(from) {
        from -= 1;
    }
    let mut to = (from + LINE_CAP).min(line.len());
    while !line.is_char_boundary(to) {
        to -= 1;
    }
    let mut cut = String::with_capacity(LINE_CAP + 8);
    if from > 0 {
        cut.push('…');
    }
    cut.push_str(&line[from..to]);
    if to < line.len() {
        cut.push('…');
    }
    cut
}

/// Searches a piece of text that has lines (a body, a message): one hit for each line
/// that holds the needle, up to [`TEXT_HITS`] of them. False when the search is to end.
fn search_text(bytes: &[u8], needle: &Needle, seq: u64, place: Place, message: Option<usize>, out: &mut Out) -> bool {
    // Bytes that are no text are searched as the text they come nearest to.
    let text = String::from_utf8_lossy(bytes);
    let folded: Cow<str> = if needle.case_sensitive { Cow::Borrowed("") } else { Cow::Owned(text.to_ascii_lowercase()) };
    let (mut from, mut found) = (0, 0);
    while let Some(at) = needle.find(&text, &folded, from).filter(|_| found < TEXT_HITS) {
        found += 1;
        if !out.hit(seq, place, line_around(&text, at, needle.text.len()), message) {
            return false;
        }
        // On with the line after this one.
        match text[at..].find('\n') {
            Some(nl) => from = at + nl + 1,
            None => break,
        }
    }
    true
}

fn search_headers(headers: &[Header], needle: &Needle, seq: u64, place: Place, out: &mut Out) -> bool {
    for header in headers {
        let line = format!("{}: {}", header.name, String::from_utf8_lossy(&header.value));
        if needle.is_in(&line) && !out.hit(seq, place, line, None) {
            return false;
        }
    }
    true
}

/// Up to [`BODY_CAP`] bytes of a body's file. Empty when there is none.
fn read_body(path: &Path) -> Vec<u8> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    // Not what is no file: a FIFO there would hold the search for good.
    if let Ok(file) = geist_core::files::open_regular(path) {
        let _ = file.take(BODY_CAP as u64).read_to_end(&mut bytes);
    }
    bytes
}

/// A body as it is to be searched: its content-encoding undone where that can be done, as
/// it was sent where it cannot.
fn decoded<'a>(headers: &[Header], body: &'a [u8]) -> Cow<'a, [u8]> {
    let coding = headers.iter().find(|h| h.name.eq_ignore_ascii_case("content-encoding")).map(|h| h.value.as_slice());
    match render::decode_body(coding, body, BODY_CAP) {
        Some((_, Some(bytes))) => Cow::Owned(bytes),
        _ => Cow::Borrowed(body),
    }
}

/// One exchange. False when the search is to end.
fn search_exchange(reader: &SessionReader, seq: u64, needle: &Needle, out: &mut Out) -> bool {
    // An exchange without a record (a tunnel; a file that is gone) has nothing more.
    let Ok(raw) = reader.raw(seq) else { return true };
    if !search_headers(&raw.req_headers, needle, seq, Place::RequestHeader, out) || !search_headers(&raw.req_trailers, needle, seq, Place::RequestHeader, out) {
        return false;
    }
    let body = read_body(&reader.request_body_path(seq));
    if !body.is_empty() && !search_text(&decoded(&raw.req_headers, &body), needle, seq, Place::RequestBody, None, out) {
        return false;
    }
    if !search_headers(&raw.res_headers, needle, seq, Place::ResponseHeader, out) || !search_headers(&raw.res_trailers, needle, seq, Place::ResponseHeader, out) {
        return false;
    }
    let body = read_body(&reader.response_body_path(seq));
    if !body.is_empty() && !search_text(&decoded(&raw.res_headers, &body), needle, seq, Place::ResponseBody, None, out) {
        return false;
    }
    if reader.ws_path(seq).is_file() {
        // In the order the viewer lists them: a hit says which message to open.
        for (at, message) in reader.ws_messages(seq, geist_core::ws::Keep::VIEW).unwrap_or_default().iter().enumerate() {
            if !message.data.is_empty() && !search_text(&message.data, needle, seq, Place::WebSocket, Some(at), out) {
                return false;
            }
        }
    }
    true
}

fn run(dir: &Path, needle: &Needle, out: &mut Out, waker: &dyn Fn()) {
    let Ok(reader) = Session::open(dir) else { return };
    let Ok(entries) = reader.entries() else { return };
    for entry in entries.iter().rev() {
        // Past the cap the search goes on until it finds one hit more: only then is it
        // known that there was more to find.
        if !out.open() {
            break;
        }
        out.examined.fetch_add(1, Ordering::Relaxed);
        let before = out.sent;
        // Of a tunnel the index knows the host, of an exchange the URL.
        let url = entry.json["url"].as_str().or_else(|| entry.json["host"].as_str()).unwrap_or_default();
        let go_on = (!needle.is_in(url) || out.hit(entry.seq, Place::Url, url.to_string(), None)) && search_exchange(&reader, entry.seq, needle, out);
        if out.sent > before {
            waker();
        }
        if !go_on {
            break;
        }
    }
}
