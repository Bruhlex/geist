//! A detail pane: the tabs of one exchange, drawn from the pages `viewers` makes.
//!
//! A [`Pane`] is what one such pane keeps: which viewer the person chose, the page that is
//! shown (made once for each state of the files it comes from), and the worker that is
//! making a heavy one. [`tab_bar`] and [`tab_body`] draw it. Neither knows of the list: an
//! exchange is a session directory and a number, so the pane beside the list and the
//! answer pane of a request sent from the window are the same code with a `Pane` each.

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use rune::image::{Image, ImageCache};
use rune::{Color, Cursor, El, GrowthSpec, Span, SurfaceFit, Tx, col, el, memo, row, text};
use geist_core::session::Session;

use crate::parts;
use crate::theme::{self, PAD, SetIn, Ui, scroll, tool_button};
use crate::viewers::{self, Content, Group, LIGHT, Page, Phase, ViewState, Viewer, WORKER_ABOVE, WsMessage};
use crate::window::{Tab, WinState, size_label};

/// Called from a worker when the page it made is there: wakes the window.
pub type Waker = Arc<dyn Fn() + Send + Sync>;

/// How long the window waits for a worker before it says "loading": long enough for a
/// body of a megabyte, too short to be felt.
const GRACE: Duration = Duration::from_millis(40);

/// What a pane has of a page that was asked for.
pub enum Loaded {
    Ready(Arc<Page>),
    /// A worker is reading `bytes`. `stale` is the page as it was before its files
    /// changed, when there is one: better shown than nothing.
    Loading { bytes: u64, stale: Option<Arc<Page>> },
}

/// What a page was made from.
#[derive(Clone, PartialEq, Debug)]
struct Key {
    dir: PathBuf,
    seq: u64,
    tab: Tab,
    viewer: Viewer,
    /// What else of the pane's choices the page depends on ([`ViewState::variant`]).
    variant: u64,
    /// The state of the exchange's files ([`viewers::stamp`]).
    stamp: u64,
}

impl Key {
    /// The same page of the same exchange, whatever state its files are in.
    fn same_subject(&self, other: &Key) -> bool {
        (&self.dir, self.seq, self.tab, self.viewer, self.variant) == (&other.dir, other.seq, other.tab, other.viewer, other.variant)
    }
}

/// Wakes the window when the worker is through, however it ends.
struct WakeOnDrop(Option<Waker>);

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        if let Some(wake) = &self.0 {
            wake();
        }
    }
}

/// One detail pane's state.
#[derive(Default)]
pub struct Pane {
    pub view: ViewState,
    /// Wait for a page however long it takes: a picture of the window (a scene) must not
    /// say "loading".
    pub patient: bool,
    shown: RefCell<Option<(Key, Arc<Page>)>>,
    loading: RefCell<Option<(Key, u64, Receiver<Page>)>>,
    waker: Option<Waker>,
    images: OnceCell<ImageCache>,
    /// The picture of the page that is shown, with the bytes it was decoded from. The
    /// bytes are held, not their address: an address is free again when its page is gone,
    /// and the next page's bytes are often put right there.
    image: RefCell<Option<(Arc<[u8]>, Image)>>,
    /// The open WebSocket message as text, by its page ([`Pane::identity`]), its place and
    /// whether as hex.
    payload: RefCell<Option<((u64, usize, bool), Rc<(String, Vec<String>)>)>>,
    /// The page that was drawn last and its number, and the last number given out.
    drawn: RefCell<Option<(Arc<Page>, u64)>>,
    pages: std::cell::Cell<u64>,
}

impl Pane {
    /// A pane whose workers wake the window with `waker`.
    pub fn with_waker(waker: Option<Waker>) -> Pane {
        Pane { waker, ..Pane::default() }
    }

    pub fn set_waker(&mut self, waker: Waker) {
        self.waker = Some(waker);
    }

    pub fn waker(&self) -> Option<Waker> {
        self.waker.clone()
    }

    /// The page of `tab` of exchange `seq` of the session in `dir`, with the viewer this
    /// pane has chosen. It is made once and kept until a file it was made from changes.
    /// A light page is made here; a heavy one on a worker, which wakes the window when it
    /// is there, and until then this says `Loading`.
    pub fn page(&self, dir: &Path, seq: u64, conn: Option<u64>, tab: Tab) -> Loaded {
        let reader = match Session::open(dir) {
            Ok(reader) => reader,
            Err(e) => return Loaded::Ready(Arc::new(Page::nothing(e.to_string()))),
        };
        let viewer = self.view.viewer(tab);
        let key = Key { dir: dir.to_path_buf(), seq, tab, viewer, variant: self.view.variant(tab), stamp: viewers::stamp(&reader, seq, conn) };
        if let Some((have, page)) = self.shown.borrow().as_ref()
            && *have == key
        {
            return Loaded::Ready(page.clone());
        }
        let stale = || self.shown.borrow().as_ref().filter(|(have, _)| have.same_subject(&key)).map(|(_, page)| page.clone());

        let mut loading = self.loading.borrow_mut();
        if let Some((asked, bytes, pages)) = loading.as_ref() {
            match pages.try_recv() {
                Ok(page) => {
                    let page = Arc::new(page);
                    let (asked, ..) = loading.take().expect("it was there");
                    let fresh = asked == key;
                    if asked.same_subject(&key) {
                        *self.shown.borrow_mut() = Some((asked, page.clone()));
                    }
                    if fresh {
                        return Loaded::Ready(page);
                    }
                    // What was asked for has changed meanwhile: it is made again, below.
                }
                // One worker at a time for a page: it is waited for even when the files
                // have moved on, and the page is made again when it is through.
                Err(TryRecvError::Empty) if asked.same_subject(&key) => return Loaded::Loading { bytes: *bytes, stale: stale() },
                // Nobody looks at that page any more; its worker ends by itself.
                Err(TryRecvError::Empty) => *loading = None,
                Err(TryRecvError::Disconnected) => {
                    // The worker died making it. Making it again would end the same way.
                    let (asked, ..) = loading.take().expect("it was there");
                    let page = Arc::new(Page::nothing("This could not be read: making its page failed."));
                    *self.shown.borrow_mut() = Some((asked.clone(), page.clone()));
                    if asked.same_subject(&key) {
                        return Loaded::Ready(page);
                    }
                }
            }
        }

        let weight = viewers::weight(&reader, seq, conn, tab, viewer);
        if weight <= LIGHT {
            let page = Arc::new(viewers::page(&reader, seq, conn, tab, &self.view));
            *self.shown.borrow_mut() = Some((key, page.clone()));
            return Loaded::Ready(page);
        }
        let (send, pages) = mpsc::channel();
        let (view, waker) = (self.view.clone(), self.waker.clone());
        let worker = std::thread::Builder::new().name("geist-detail".into()).spawn(move || {
            let _wake = WakeOnDrop(waker);
            let _ = send.send(viewers::page(&reader, seq, conn, tab, &view));
        });
        if worker.is_err() {
            // No thread to be had: slow is better than nothing.
            let page = Arc::new(match Session::open(dir) {
                Ok(reader) => viewers::page(&reader, seq, conn, tab, &self.view),
                Err(e) => Page::nothing(e.to_string()),
            });
            *self.shown.borrow_mut() = Some((key, page.clone()));
            return Loaded::Ready(page);
        }
        // A page of middling weight is nearly always there within the blink it takes to
        // say "loading" and take it back.
        let waited = if self.patient {
            pages.recv().ok()
        } else if weight <= WORKER_ABOVE {
            pages.recv_timeout(GRACE).ok()
        } else {
            None
        };
        match waited {
            Some(page) => {
                let page = Arc::new(page);
                *self.shown.borrow_mut() = Some((key, page.clone()));
                Loaded::Ready(page)
            }
            None => {
                let stale = stale();
                *loading = Some((key, weight, pages));
                Loaded::Loading { bytes: weight, stale }
            }
        }
    }

    /// The picture in `bytes`, decoded once (on the toolkit's worker) for as long as its
    /// page is shown. Only the first frame of an animation.
    fn image(&self, bytes: &Arc<[u8]>) -> Image {
        if let Some((have, image)) = self.image.borrow().as_ref()
            && Arc::ptr_eq(have, bytes)
        {
            return image.clone();
        }
        let cache = self.images.get_or_init(|| ImageCache::new(self.waker.clone().unwrap_or_else(|| Arc::new(|| {}))));
        // As large as it is, up to what the toolkit holds of one picture: never made larger.
        let image = cache.load_scaled(bytes.clone(), 4096.0, 1.0);
        if self.patient {
            let _ = image.wait();
        }
        *self.image.borrow_mut() = Some((bytes.clone(), image.clone()));
        image
    }

    /// A number for `page` that no other page of this pane gets: what anything kept for a
    /// page is kept by. The page is held for as long as its number is current, so that it
    /// is the same page, not another one where it was.
    fn identity(&self, page: &Arc<Page>) -> u64 {
        let mut drawn = self.drawn.borrow_mut();
        if let Some((have, number)) = drawn.as_ref()
            && Arc::ptr_eq(have, page)
        {
            return *number;
        }
        self.pages.set(self.pages.get() + 1);
        *drawn = Some((page.clone(), self.pages.get()));
        self.pages.get()
    }

    /// The open message of `page` as the pane shows it, made once.
    fn payload(&self, page: &Arc<Page>, message: &WsMessage, at: usize) -> Rc<(String, Vec<String>)> {
        let key = (self.identity(page), at, self.view.message_hex);
        if let Some((have, payload)) = self.payload.borrow().as_ref()
            && *have == key
        {
            return payload.clone();
        }
        let payload = Rc::new(viewers::payload(message, self.view.message_hex));
        *self.payload.borrow_mut() = Some((key, payload.clone()));
        payload
    }
}

// ── Drawing ─────────────────────────────────────────────────────────────────────────────────

/// How a handler finds the pane it belongs to in the window's state.
pub type Lens = fn(&mut WinState) -> &mut Pane;

/// The tabs of a detail pane, to stand at the foot of its head, named for an exchange of
/// protocol `proto` ([`Tab::title_for`]). `choose` is what a press does.
pub fn tab_bar(ui: &Ui, tabs: &[Tab], active: Tab, proto: &str, choose: fn(&mut WinState, Tab)) -> El {
    let mut bar = parts::tab_row();
    for &tab in tabs {
        bar = bar.child(parts::tab(ui, tab.title_for(proto), active == tab).on_press(move |s: &mut WinState| choose(s, tab)));
    }
    bar
}

fn small(ui: &Ui, t: impl Into<String>) -> El {
    text(t).set_in(theme::small()).color(ui.text_muted)
}

/// What there is to say when there is nothing to show, in the middle of the pane.
fn centred(ui: &Ui, what: impl Into<String>) -> El {
    col().w_full().grow(1.0).min_h(0.0).child(parts::empty(ui, &parts::TRAY, "", what, None))
}

/// One choice of a switch between ways of showing the same thing.
fn choice(ui: &Ui, label: &str, active: bool) -> El {
    parts::segment(ui, label, active)
}

fn copy_button(ui: &Ui, label: &str, what: Arc<str>) -> El {
    parts::icon_text_button(ui, &parts::COPY, label).help("Copy to the clipboard")
        .on_press_tx(move |_: &mut WinState, tx: &mut Tx| tx.copy(what.to_string()))
}

/// The body of a detail pane: the page of `tab` of exchange `seq` of the session in `dir`
/// — the viewer switch and Copy, what is to be said about the content, the content.
pub fn tab_body(ui: &Rc<Ui>, pane: &Pane, name: &str, dir: &Path, seq: u64, conn: Option<u64>, tab: Tab, lens: Lens) -> El {
    let (page, loading) = match pane.page(dir, seq, conn, tab) {
        Loaded::Ready(page) => (page, None),
        Loaded::Loading { bytes, stale: Some(page) } => (page, Some(bytes)),
        Loaded::Loading { bytes, stale: None } => return theme::swapped(format!("{name}-{seq}-{tab:?}-loading"), centred(ui, format!("Loading {}…", size_label(bytes)))),
    };
    // What keeps its place when this is drawn again, and loses it when another exchange,
    // tab or viewer is shown: the scroll offset, a selection.
    let key = format!("{name}-{seq}-{tab:?}-{:?}{}", page.viewer, if page.changed == Some(true) { "-changed" } else { "" });

    let mut bar = row().w_full().gap(8.0).center_y().flex_wrap();
    // Where the rules changed this side: as it came, or as it went on.
    if let Some(shown) = page.changed {
        let set = move |s: &mut WinState, changed: bool| {
            let view = &mut lens(s).view;
            match tab {
                Tab::Request => view.request_changed = changed,
                Tab::Response => view.response_changed = changed,
                _ => {}
            }
        };
        let (was, now) = if tab == Tab::Response { ("What the site sent", "What the client got") } else { ("What the client sent", "What the site saw") };
        bar = bar
            .child(parts::track(ui).key(format!("{name}-versions"))
                .child(choice(ui, "Original", !shown).help(was).on_press(move |s: &mut WinState| set(s, false)))
                .child(choice(ui, "Changed", shown).help(now).on_press(move |s: &mut WinState| set(s, true))));
    }
    let mut viewers = parts::track(ui);
    for &viewer in &page.choices {
        viewers = viewers.child(choice(ui, viewer.title(), viewer == page.viewer).on_press(move |s: &mut WinState| {
            let view = &mut lens(s).view;
            match tab {
                Tab::Request => view.request = viewer,
                Tab::Response => view.response = viewer,
                _ => {}
            }
        }));
    }
    if !page.choices.is_empty() {
        bar = bar.child(viewers);
    }
    bar = bar.child(el().grow(1.0));
    if let Some(bytes) = loading {
        bar = bar.child(small(ui, format!("reading {} again…", size_label(bytes))));
    }
    if let Some((label, what)) = &page.copy {
        bar = bar.child(copy_button(ui, label, what.clone()));
    }
    let mut top = col().w_full().px(PAD).pt(10.0).pb(10.0).gap(8.0);
    if !page.choices.is_empty() || page.copy.is_some() || loading.is_some() {
        top = top.child(bar);
    }
    let mut notes = page.notes.clone();
    // Which version anybody else saw is not a footnote: it is said in the rules' colour.
    if page.changed.is_some() && !notes.is_empty() {
        top = top.child(text(notes.remove(0)).set_in(theme::small_strong()).color(ui.accent_light).wrap().selectable(true));
    }
    let content = match &page.content {
        Content::Nothing(why) => centred(ui, why.clone()),
        Content::Text(body) => scrolling(ui, &key, long_text(ui, &key, pane, &page, body, page.viewer == Viewer::Json)),
        Content::Head(lines) => scrolling(ui, &key, head_table(ui, &key, pane, &page, lines)),
        Content::Table(groups) => scrolling(ui, &key, tables(ui, groups)),
        Content::Image { bytes, format, shown } => picture(ui, pane, bytes, format, *shown, &mut notes, tab, lens),
        Content::Messages(messages) => messages_view(ui, pane, &key, &page, messages, lens),
        Content::Timing { phases, total, facts } => scrolling(ui, &key, timing(ui, phases, *total, facts)),
    };
    let noted = !notes.is_empty() || !page.notes.is_empty();
    for note in notes {
        top = top.child(small(ui, note).wrap().selectable(true));
    }
    // A page with nothing to choose and nothing to say needs no bar of its own.
    let bare = page.choices.is_empty() && page.copy.is_none() && loading.is_none() && page.changed.is_none() && !noted;
    let mut body = col().w_full().grow(1.0).min_h(0.0);
    if !bare {
        body = body.child(top).child(parts::rule(ui));
    }
    // Keyed by what it shows: another exchange, tab or viewer is another body, shown at once.
    theme::swapped(format!("{key}-body"), body.child(content))
}

/// `content` in a box that scrolls and fills what is left of the pane.
fn scrolling(ui: &Ui, key: &str, content: El) -> El {
    let page = col().key(format!("{key}-scroll")).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).px(PAD).py(14.0).child(content);
    el().w_full().grow(1.0).min_h(0.0).child(scroll(ui, page))
}

/// How wide the names of a list of names and values stand.
const NAME_W: f32 = 176.0;

/// A head as a table: its first line as it stands, then a line for every field with the
/// name in a quiet ink and the value beside it, so that a value that runs over several
/// lines hangs under its own beginning and never under a name.
fn head_table(ui: &Ui, key: &str, pane: &Pane, page: &Arc<Page>, lines: &str) -> El {
    memo(format!("{key}-head"), pane.identity(page), || {
        let mut all = col().w_full().selection_group(true);
        for (number, line) in lines.lines().enumerate() {
            // A pseudo-header's name begins with a colon: the one that ends it comes after.
            let colon = line.get(1..).and_then(|rest| rest.find(':')).map(|colon| colon + 1);
            all = match colon {
                _ if number == 0 => all.child(text(line.to_string()).set_in(theme::data()).color(ui.text_primary).wrap_anywhere().selectable(true)
                    .spans(vec![Span::new(0, line.len()).weight(600.0)]).pb(8.0)),
                _ if line.is_empty() => all.child(el().h(8.0)),
                Some(colon) => all.child(row().w_full().py(2.0).gap(12.0).items_start()
                    .child(row().w(NAME_W).child(text(line[..colon].to_string()).set_in(theme::data()).color(ui.text_muted).wrap_anywhere().selectable(true).shrink().min_w(0.0)))
                    .child(text(line[colon + 1..].trim_start().to_string()).set_in(theme::data()).color(ui.text_primary).wrap_anywhere().selectable(true).grow(1.0).min_w(0.0))),
                // A title between two lists of fields ("Trailers").
                None => all.child(parts::section_title(ui, line).pt(10.0).pb(4.0)),
            };
        }
        all
    })
}

/// No more of a body than this is coloured, and with no more spans: what is longer is
/// shown in one ink from there on, as all of it was before.
const JSON_COLOURED: usize = 96 * 1024;
const JSON_SPANS: usize = 6000;

/// The parts of a JSON text, for tinting: the names, the strings, the numbers and the three
/// words. A text that is no JSON gets whatever of it reads like some; nothing depends on it.
fn json_spans(ui: &Ui, body: &str) -> Vec<Span> {
    // Restrained: each ink a step towards the text's own.
    let soft = |ink: Color| ink.mix(ui.text_primary, 0.38);
    let (name, string, number, word) = (soft(ui.accent_purple), soft(ui.accent_green), soft(ui.accent_amber), soft(ui.accent_light));
    let bytes = body.as_bytes();
    let end = bytes.len().min(JSON_COLOURED);
    let mut spans = Vec::new();
    let mut at = 0;
    while at < end && spans.len() < JSON_SPANS {
        match bytes[at] {
            b'"' => {
                let from = at;
                at += 1;
                while at < bytes.len() && bytes[at] != b'"' {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                at = (at + 1).min(bytes.len());
                let after = bytes[at..].iter().find(|byte| !byte.is_ascii_whitespace());
                spans.push(Span::new(from, at).color(if after == Some(&b':') { name } else { string }));
            }
            b'-' | b'0'..=b'9' => {
                let from = at;
                while at < bytes.len() && matches!(bytes[at], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                    at += 1;
                }
                spans.push(Span::new(from, at).color(number));
            }
            b't' | b'f' | b'n' => {
                let from = at;
                while at < bytes.len() && bytes[at].is_ascii_lowercase() {
                    at += 1;
                }
                if matches!(&body[from..at], "true" | "false" | "null") {
                    spans.push(Span::new(from, at).color(word));
                }
            }
            _ => at += 1,
        }
    }
    spans
}

/// A long piece of text, to read, select and copy. It is built into the tree once for
/// each page: a quarter of a megabyte is not copied again with every frame.
fn long_text(ui: &Ui, key: &str, pane: &Pane, page: &Arc<Page>, body: &str, json: bool) -> El {
    memo(format!("{key}-text"), pane.identity(page), || {
        let mut shown = text(body).set_in(theme::data()).color(ui.text_primary).wrap_anywhere().selectable(true);
        if json {
            shown = shown.spans(json_spans(ui, body));
        }
        shown
    })
}

/// Titled lists of name and value.
fn tables(ui: &Ui, groups: &[Group]) -> El {
    let mut all = col().w_full().gap(20.0).selection_group(true);
    for group in groups {
        let mut list = col().w_full();
        if !group.title.is_empty() {
            list = list.child(parts::section_title(ui, &group.title).pb(6.0));
        }
        if group.rows.is_empty() {
            list = list.child(small(ui, group.empty));
        }
        for [name, value, extra] in &group.rows {
            let mut said = col().grow(1.0).min_w(0.0).gap(2.0)
                .child(text(value.clone()).set_in(theme::data()).color(ui.text_primary).wrap_anywhere().selectable(true));
            if !extra.is_empty() {
                said = said.child(small(ui, extra.clone()).wrap_anywhere().selectable(true));
            }
            list = list.child(row().w_full().py(5.0).gap(12.0).items_start().border_sides([1.0, 0.0, 0.0, 0.0], ui.border.alpha(0.7))
                // A name longer than its column (a QUIC transport parameter's) wraps there, as
                // the list's cells cut theirs: never over the value beside it.
                .child(row().w(NAME_W).child(text(name.clone()).set_in(theme::body()).color(ui.text_muted).wrap_anywhere().selectable(true).shrink().min_w(0.0)))
                .child(said));
        }
        all = all.child(list);
    }
    all
}

/// A picture, as large as it is and no larger than the pane; or why it is not shown, and
/// the way to its bytes.
#[allow(clippy::too_many_arguments)]
fn picture(ui: &Ui, pane: &Pane, bytes: &Arc<[u8]>, format: &str, shown: bool, notes: &mut Vec<String>, tab: Tab, lens: Lens) -> El {
    let to_hex = move |s: &mut WinState| {
        let view = &mut lens(s).view;
        match tab {
            Tab::Request => view.request = Viewer::Hex,
            _ => view.response = Viewer::Hex,
        }
    };
    let refused = |why: String| {
        col().w_full().grow(1.0).min_h(0.0).child(parts::empty(ui, &parts::WARN, "The picture is not shown", why, Some(row().child(tool_button(ui, "Show as hex", false).on_press(to_hex)))))
    };
    if !shown {
        return refused(format!("{format} pictures cannot be shown here."));
    }
    let image = pane.image(bytes);
    if let Some(error) = image.error() {
        return refused(format!("This {format} picture could not be decoded: {}", error.0));
    }
    let Some([width, height]) = image.size() else {
        return centred(ui, "Decoding the picture…");
    };
    notes.push(format!("{width} × {height} pixels"));
    el().w_full().grow(1.0).min_h(0.0).padding(PAD).center()
        .child(el().max_w(width as f32).max_h(height as f32).aspect_fit(width as f32 / height.max(1) as f32)
            .radius(theme::R_S).fill(ui.bg_secondary).border(1.0, ui.border)
            .pixels_fit(image.pixels(), SurfaceFit::Fit))
}

const MESSAGE_H: f32 = 26.0;

/// One line of the message list.
fn message_line(ui: &Ui, m: &WsMessage, selected: bool, at: usize, lens: Lens) -> El {
    let (ink, who) = if m.from_client { (ui.accent_purple, "from the client") } else { (ui.accent_green, "from the site") };
    row().w_full().h(MESSAGE_H).px(PAD).gap(10.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border.alpha(0.6))
        .fill(if selected { ui.selected() } else { Color::TRANSPARENT })
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.035))
        .help(format!("#{} {who}", m.index))
        .on_press(move |s: &mut WinState| lens(s).view.message = Some(at))
        .child(el().w(86.0).child(text(m.time.clone()).set_in(theme::data_small()).color(ui.text_muted)))
        .child(el().w(12.0).child(rune::icon(if m.from_client { &parts::UP } else { &parts::DOWN }, 12.0).color(ink)))
        .child(el().w(46.0).child(text(m.opcode.clone()).set_in(theme::small_strong()).color(ui.text_muted)))
        .child(row().w(58.0).justify_end().child(text(size_label(m.length)).set_in(theme::data_small()).color(ui.text_secondary)))
        .child(text(m.preview.clone()).set_in(theme::data()).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
}

/// The messages of a WebSocket, and under them the one that is open.
fn messages_view(ui: &Rc<Ui>, pane: &Pane, key: &str, page: &Arc<Page>, messages: &[WsMessage], lens: Lens) -> El {
    let open = pane.view.message.filter(|at| *at < messages.len());
    let (rows, row_ui) = (page.clone(), ui.clone());
    let lines = col().key(format!("{key}-rows")).w_full().growth(GrowthSpec::default()).virtual_rows(
        messages.len(),
        MESSAGE_H,
        |_: &WinState, i| Cow::Owned(format!("m{i}")),
        move |_: &WinState, i| {
            let Content::Messages(messages) = &rows.content else { return el() };
            messages.get(i).map_or_else(el, |m| message_line(&row_ui, m, open == Some(i), i, lens))
        },
    );
    let list = el().w_full().grow(1.0).min_h(0.0)
        .child(scroll(ui, col().key(format!("{key}-scroll")).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).child(lines)));
    let Some(at) = open else {
        return col().w_full().grow(1.0).min_h(0.0).child(list)
            .child(theme::swapped(format!("{key}-no-message"), el().w_full().h(36.0).center().fill(ui.bg_secondary).border_sides([1.0, 0.0, 0.0, 0.0], ui.border).child(small(ui, "Select a message to read it."))));
    };
    let message = &messages[at];
    let payload = pane.payload(page, message, at);
    let (body, notes) = (&payload.0, &payload.1);
    let title = format!("#{} {} · {} · {}", message.index, if message.from_client { "from the client" } else { "from the site" }, message.opcode, size_label(message.length));
    let copied: Arc<str> = body.as_str().into();
    let as_hex = pane.view.message_hex;
    let mut top = col().w_full().px(PAD).pt(8.0).pb(8.0).gap(6.0).fill(ui.bg_secondary).child(
        row().w_full().gap(8.0).center_y()
            .child(text(title).set_in(theme::label()).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
            .child(parts::track(ui)
                .child(choice(ui, "Text", !as_hex).on_press(move |s: &mut WinState| lens(s).view.message_hex = false))
                .child(choice(ui, "Hex", as_hex).on_press(move |s: &mut WinState| lens(s).view.message_hex = true)))
            .child(copy_button(ui, "Copy", copied)),
    );
    for note in notes {
        top = top.child(small(ui, note.clone()).wrap());
    }
    let shown = memo(format!("{key}-payload"), (pane.identity(page), at, as_hex), || {
        text(body.as_str()).set_in(theme::data()).color(ui.text_primary).wrap_anywhere().selectable(true)
    });
    col().w_full().grow(1.0).min_h(0.0)
        .child(list)
        .child(el().w_full().h(1.0).fill(ui.border))
        // Another message, or the same as hex, is another text.
        .child(theme::swapped(format!("{key}-message-{at}-{as_hex}"), col().w_full().grow(1.2).min_h(0.0).child(top).child(el().w_full().h(1.0).fill(ui.border)).child(scrolling(ui, &format!("{key}-payload"), shown))))
}

/// The phases of an exchange as bars on one line of time, and under them when it began
/// and ended.
fn timing(ui: &Ui, phases: &[Phase], total: f64, facts: &[[String; 3]]) -> El {
    let ink = |name: &str| match name {
        "Blocked" => ui.text_muted,
        "Send" => ui.accent_purple,
        "Wait" => ui.accent_amber,
        "Receive" => ui.accent_green,
        _ => ui.accent_light,
    };
    let mut bars = col().w_full().gap(2.0);
    for phase in phases {
        let mut track = row().grow(1.0).min_w(0.0).h(8.0).radius(4.0).fill(theme::ink().alpha(0.05));
        if let Some(ms) = phase.ms.filter(|_| total > 0.0) {
            track = track
                .child(el().w_frac((phase.start / total) as f32).h_full())
                .child(el().w_frac((ms / total) as f32).min_w(2.0).h_full().radius(4.0).fill(ink(phase.name)));
        }
        let known = phase.ms.is_some();
        bars = bars.child(row().w_full().h(26.0).gap(14.0).center_y()
            .child(el().w(70.0).child(text(phase.name).set_in(theme::label()).color(if known { ui.text_primary } else { ui.text_muted })))
            .child(track)
            .child(row().w(110.0).justify_end().child(text(phase.label()).set_in(theme::data()).color(if known { ui.text_primary } else { ui.text_muted }).selectable(true))));
    }
    bars = bars.child(row().w_full().h(30.0).gap(14.0).center_y().border_sides([1.0, 0.0, 0.0, 0.0], ui.border).mt(4.0)
        .child(el().w(70.0).child(text("Total").set_in(theme::label_strong()).color(ui.text_primary)))
        .child(el().grow(1.0))
        .child(row().w(110.0).justify_end().child(text(format!("{total:.1} ms")).set_in(theme::data()).color(ui.text_primary).selectable(true))));
    col().w_full().gap(22.0).selection_group(true)
        .child(bars)
        .child(tables(ui, &[Group { title: "On the proxy's clock".into(), rows: facts.to_vec(), empty: "" }]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use geist_core::http1::Header;
    use geist_core::session::{ExchangeMeta, Outcome};

    fn exchange(session: &Arc<Session>, res: &[(&str, &str)], body: &[u8]) {
        let mut x = session
            .begin(ExchangeMeta {
                client: "127.0.0.1:50000".into(),
                host: "example.com".into(),
                method: "GET".into(),
                url: "https://example.com/".into(),
                proto: "HTTP/1.1".into(),
                upstream: "mirror".into(),
                req_headers: Vec::new(),
                req_headers_normalised: false,
                req_head_raw: None,
                conn: None,
                stream: None,
            })
            .unwrap();
        x.request_body(b"").unwrap();
        x.response_head(200, res.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect());
        x.response_body(body).unwrap();
        x.finish(Outcome::Complete).unwrap();
    }

    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut crc = flate2::Crc::new();
        crc.update(kind);
        crc.update(data);
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc.sum().to_be_bytes());
    }

    /// A grey PNG of this size, padded with a text chunk to `len` bytes.
    fn png(width: u32, height: u32, len: usize) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
        chunk(&mut out, b"IHDR", &ihdr);
        let raw = vec![0u8; ((width + 1) * height) as usize];
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&raw).unwrap();
        let idat = z.finish().unwrap();
        let fixed = out.len() + 12 + idat.len() + 12 + 12;
        chunk(&mut out, b"tEXt", &vec![b'x'; len - fixed]);
        chunk(&mut out, b"IDAT", &idat);
        chunk(&mut out, b"IEND", &[]);
        assert_eq!(out.len(), len);
        out
    }

    fn ready(pane: &Pane, dir: &Path, seq: u64, tab: Tab) -> Arc<Page> {
        match pane.page(dir, seq, None, tab) {
            Loaded::Ready(page) => page,
            Loaded::Loading { .. } => panic!("loading"),
        }
    }

    /// The pane keeps the open message's text and the decoded picture for the page that is
    /// shown. A page that is gone frees its memory, and the next page is often put exactly
    /// there: what is kept must be told apart by more than where a page was.
    #[test]
    fn what_is_kept_for_one_page_is_never_shown_for_another() {
        const SIZES: [usize; 5] = [300, 1000, 5000, 20_000, 100_000];
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("session");
        let session = Session::create(&dir).unwrap();
        let ws = [("upgrade", "websocket")];
        exchange(&session, &ws, b""); // 1: socket A
        exchange(&session, &[], b"plain"); // 2
        exchange(&session, &ws, b""); // 3: socket B
        for len in SIZES {
            exchange(&session, &[], &png(2, 1, len)); // 2 wide, 1 high
            exchange(&session, &[], b"plain");
            exchange(&session, &[], &png(1, 2, len + len / 50)); // 1 wide, 2 high, a little longer
        }
        drop(session);
        let reader = Session::open(&dir).unwrap();
        std::fs::create_dir_all(dir.join("raw/ws")).unwrap();
        for (seq, text) in [(1u64, "message of socket A"), (3, "message of socket B")] {
            use base64::Engine as _;
            let line = serde_json::json!({"t": "2026-11-30T10:14:02.150+01:00", "dir": "out", "opcode": "text", "fin": true, "rsv1": false, "masked": false,
                "length": text.len(), "payload_b64": base64::engine::general_purpose::STANDARD.encode(text), "truncated": false});
            std::fs::write(reader.ws_path(seq), format!("{line}\n")).unwrap();
        }

        // As the window uses the pane: a socket and its first message; something else; another
        // socket and its first message.
        let mut pane = Pane { patient: true, ..Pane::default() };
        let shown = |pane: &Pane, seq: u64| {
            let page = ready(pane, &dir, seq, Tab::WebSocket);
            let Content::Messages(messages) = &page.content else { panic!("{:?}", page.content) };
            (pane.payload(&page, &messages[0], 0).0.clone(), pane.identity(&page))
        };
        let (text_a, page_a) = shown(&pane, 1);
        let other = pane.identity(&ready(&pane, &dir, 2, Tab::WebSocket));
        let (text_b, page_b) = shown(&pane, 3);
        assert_eq!((text_a.as_str(), text_b.as_str()), ("message of socket A", "message of socket B"));
        assert!(page_a != other && other != page_b && page_a != page_b, "three pages, and the numbers {page_a}, {other}, {page_b}");
        // The same page again is the same page.
        assert_eq!(shown(&pane, 3), (text_b, page_b));

        pane.view.response = Viewer::Image;
        for (n, len) in SIZES.into_iter().enumerate() {
            let first = 4 + 3 * n as u64;
            let picture = |pane: &Pane, seq: u64| {
                let page = ready(pane, &dir, seq, Tab::Response);
                let Content::Image { bytes, .. } = &page.content else { panic!("{:?}", page.content) };
                let image = pane.image(bytes);
                let _ = image.wait();
                image.size()
            };
            assert_eq!(picture(&pane, first), Some([2, 1]), "{len} bytes");
            let _ = ready(&pane, &dir, first + 1, Tab::Response);
            assert_eq!(picture(&pane, first + 2), Some([1, 2]), "{len} bytes: the picture of the exchange before is shown");
        }
    }
}
