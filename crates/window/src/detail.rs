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
use rune::{Align, Color, Cursor, El, GrowthSpec, Span, SurfaceFit, Tx, col, el, memo, row, text};
use geist_core::session::Session;

use crate::theme::{self, Ui, font, mono, scroll, tool_button};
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
    /// The state of the exchange's files ([`viewers::stamp`]).
    stamp: u64,
}

impl Key {
    /// The same page of the same exchange, whatever state its files are in.
    fn same_subject(&self, other: &Key) -> bool {
        (&self.dir, self.seq, self.tab, self.viewer) == (&other.dir, other.seq, other.tab, other.viewer)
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
    /// The picture of the page that is shown, by the address of its bytes.
    image: RefCell<Option<(usize, Image)>>,
    /// The open WebSocket message as text, by its page, its place and whether as hex.
    payload: RefCell<Option<((usize, usize, bool), Rc<(String, Vec<String>)>)>>,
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
        let key = Key { dir: dir.to_path_buf(), seq, tab, viewer, stamp: viewers::stamp(&reader, seq, conn) };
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
        let at = Arc::as_ptr(bytes) as *const u8 as usize;
        if let Some((have, image)) = self.image.borrow().as_ref()
            && *have == at
        {
            return image.clone();
        }
        let cache = self.images.get_or_init(|| ImageCache::new(self.waker.clone().unwrap_or_else(|| Arc::new(|| {}))));
        // As large as it is, up to what the toolkit holds of one picture: never made larger.
        let image = cache.load_scaled(bytes.clone(), 4096.0, 1.0);
        if self.patient {
            let _ = image.wait();
        }
        *self.image.borrow_mut() = Some((at, image.clone()));
        image
    }

    /// The open message of `page` as the pane shows it, made once.
    fn payload(&self, page: &Arc<Page>, message: &WsMessage, at: usize) -> Rc<(String, Vec<String>)> {
        let key = (Arc::as_ptr(page) as usize, at, self.view.message_hex);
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

/// The tabs of a detail pane. `choose` is what a press does.
pub fn tab_bar(ui: &Ui, tabs: &[Tab], active: Tab, choose: fn(&mut WinState, Tab)) -> El {
    let mut bar = row().w_full().gap(4.0).flex_wrap();
    for &tab in tabs {
        bar = bar.child(tool_button(ui, tab.title(), active == tab).role("tab").on_press(move |s: &mut WinState| choose(s, tab)));
    }
    bar
}

fn small(ui: &Ui, t: impl Into<String>) -> El {
    text(t).font(font(400.0, 11.5, 16.0)).color(ui.text_muted)
}

/// A sentence in the middle of the pane.
fn centred(ui: &Ui, what: impl Into<String>) -> El {
    el().w_full().grow(1.0).min_h(0.0).center().px(40.0)
        .child(text(what).font(font(400.0, 13.0, 19.0)).color(ui.text_muted).wrap().align(Align::Center).selectable(true))
}

/// One choice of a switch: smaller than a tab, so the two do not read as one bar.
fn choice(ui: &Ui, label: &str, active: bool) -> El {
    el().h(22.0).px(9.0).center().radius(4.0)
        .fill(if active { ui.accent_blue.alpha(0.22) } else { Color::TRANSPARENT })
        .border(1.0, if active { ui.accent_blue } else { ui.border })
        .hover(theme::ink().alpha(0.05))
        .cursor(Cursor::Pointer).role("tab").label(label)
        .child(text(label).font(font(500.0, 11.5, 14.0)).color(if active { theme::ink() } else { ui.text_muted }))
}

fn copy_button(ui: &Ui, label: &str, what: Arc<str>) -> El {
    choice(ui, label, false).role("button").help("Copy to the clipboard")
        .on_press_tx(move |_: &mut WinState, tx: &mut Tx| tx.copy(what.to_string()))
}

/// The body of a detail pane: the page of `tab` of exchange `seq` of the session in `dir`
/// — the viewer switch and Copy, what is to be said about the content, the content.
pub fn tab_body(ui: &Rc<Ui>, pane: &Pane, name: &str, dir: &Path, seq: u64, conn: Option<u64>, tab: Tab, lens: Lens) -> El {
    let (page, loading) = match pane.page(dir, seq, conn, tab) {
        Loaded::Ready(page) => (page, None),
        Loaded::Loading { bytes, stale: Some(page) } => (page, Some(bytes)),
        Loaded::Loading { bytes, stale: None } => return centred(ui, format!("Loading {}…", size_label(bytes))),
    };
    // What keeps its place when this is drawn again, and loses it when another exchange,
    // tab or viewer is shown: the scroll offset, a selection.
    let key = format!("{name}-{seq}-{tab:?}-{:?}", page.viewer);

    let mut bar = row().w_full().gap(4.0).center_y().flex_wrap();
    for &viewer in &page.choices {
        bar = bar.child(choice(ui, viewer.title(), viewer == page.viewer).on_press(move |s: &mut WinState| {
            let view = &mut lens(s).view;
            match tab {
                Tab::Request => view.request = viewer,
                Tab::Response => view.response = viewer,
                _ => {}
            }
        }));
    }
    bar = bar.child(el().grow(1.0));
    if let Some(bytes) = loading {
        bar = bar.child(small(ui, format!("reading {} again…", size_label(bytes))));
    }
    if let Some((label, what)) = &page.copy {
        bar = bar.child(copy_button(ui, label, what.clone()));
    }
    let mut top = col().w_full().px(14.0).pt(10.0).pb(8.0).gap(6.0);
    if !page.choices.is_empty() || page.copy.is_some() || loading.is_some() {
        top = top.child(bar);
    }
    let mut notes = page.notes.clone();
    let content = match &page.content {
        Content::Nothing(why) => centred(ui, why.clone()),
        Content::Text(body) => scrolling(ui, &key, long_text(ui, &key, &page, body, false)),
        Content::Head(lines) => scrolling(ui, &key, long_text(ui, &key, &page, lines, true)),
        Content::Table(groups) => scrolling(ui, &key, tables(ui, groups)),
        Content::Image { bytes, format, shown } => picture(ui, pane, bytes, format, *shown, &mut notes, tab, lens),
        Content::Messages(messages) => messages_view(ui, pane, &key, &page, messages, lens),
        Content::Timing { phases, total, facts } => scrolling(ui, &key, timing(ui, phases, *total, facts)),
    };
    for note in notes {
        top = top.child(small(ui, note).wrap().selectable(true));
    }
    col().w_full().grow(1.0).min_h(0.0).child(top).child(el().w_full().h(1.0).fill(ui.border)).child(content)
}

/// `content` in a box that scrolls and fills what is left of the pane.
fn scrolling(ui: &Ui, key: &str, content: El) -> El {
    let page = col().key(format!("{key}-scroll")).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).padding(14.0).child(content);
    el().w_full().grow(1.0).min_h(0.0).child(scroll(ui, page))
}

/// The names of a head's lines, for tinting: all of the first line, and of every other the
/// part before its colon (a pseudo-header's begins with one).
fn head_spans(ui: &Ui, lines: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut at = 0;
    for (number, line) in lines.split_inclusive('\n').enumerate() {
        let shown = line.trim_end_matches('\n');
        if number == 0 {
            spans.push(Span::new(at, at + shown.len()).weight(600.0));
        } else if let Some(colon) = shown.get(1..).and_then(|rest| rest.find(':')).map(|colon| colon + 1) {
            spans.push(Span::new(at, at + colon).color(ui.accent_blue));
        } else if !shown.is_empty() {
            // A title between two lists of fields ("Trailers").
            spans.push(Span::new(at, at + shown.len()).color(ui.text_muted));
        }
        at += line.len();
    }
    spans
}

/// A long piece of text, to read, select and copy. It is built into the tree once for
/// each page: a quarter of a megabyte is not copied again with every frame.
fn long_text(ui: &Ui, key: &str, page: &Arc<Page>, body: &str, head: bool) -> El {
    memo(format!("{key}-text"), Arc::as_ptr(page) as usize, || {
        let mut shown = text(body).font(mono(12.0)).color(ui.text_primary).wrap_anywhere().selectable(true);
        if head {
            shown = shown.spans(head_spans(ui, body));
        }
        shown
    })
}

/// Titled lists of name and value.
fn tables(ui: &Ui, groups: &[Group]) -> El {
    let mut all = col().w_full().gap(18.0).selection_group(true);
    for group in groups {
        let mut list = col().w_full();
        if !group.title.is_empty() {
            list = list.child(text(group.title.to_uppercase()).font(font(500.0, 10.0, 14.0)).color(ui.text_muted).pb(6.0));
        }
        if group.rows.is_empty() {
            list = list.child(small(ui, group.empty));
        }
        for [name, value, extra] in &group.rows {
            let mut said = col().grow(1.0).min_w(0.0).gap(2.0)
                .child(text(value.clone()).font(mono(12.0)).color(ui.text_primary).wrap_anywhere().selectable(true));
            if !extra.is_empty() {
                said = said.child(small(ui, extra.clone()).wrap_anywhere().selectable(true));
            }
            list = list.child(row().w_full().py(5.0).gap(14.0).border_sides([1.0, 0.0, 0.0, 0.0], ui.border)
                .child(el().w(170.0).child(text(name.clone()).font(font(500.0, 12.0, 18.0)).color(ui.text_muted).wrap_anywhere().selectable(true)))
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
        col().w_full().grow(1.0).min_h(0.0).center().gap(12.0).px(40.0)
            .child(text(why).font(font(400.0, 13.0, 19.0)).color(ui.text_muted).wrap().align(Align::Center))
            .child(tool_button(ui, "Show as hex", false).on_press(to_hex))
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
    el().w_full().grow(1.0).min_h(0.0).padding(14.0).center()
        .child(el().max_w(width as f32).max_h(height as f32).aspect_fit(width as f32 / height.max(1) as f32)
            .radius(3.0).fill(ui.bg_secondary).border(1.0, ui.border)
            .pixels_fit(image.pixels(), SurfaceFit::Fit))
}

const MESSAGE_H: f32 = 26.0;

/// One line of the message list.
fn message_line(ui: &Ui, m: &WsMessage, selected: bool, at: usize, lens: Lens) -> El {
    let (arrow, ink, who) = if m.from_client { ("↑", ui.accent_blue, "from the client") } else { ("↓", ui.accent_green, "from the site") };
    row().w_full().h(MESSAGE_H).px(14.0).gap(10.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .fill(if selected { ui.accent_blue.alpha(0.20) } else { Color::TRANSPARENT })
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.03))
        .help(format!("#{} {who}", m.index))
        .on_press(move |s: &mut WinState| lens(s).view.message = Some(at))
        .child(el().w(86.0).child(text(m.time.clone()).font(mono(11.5)).color(ui.text_muted)))
        .child(el().w(12.0).child(text(arrow).font(font(600.0, 12.0, 14.0)).color(ink)))
        .child(el().w(46.0).child(text(m.opcode.clone()).font(font(500.0, 11.5, 14.0)).color(ui.text_muted)))
        .child(row().w(58.0).justify_end().child(small(ui, size_label(m.length))))
        .child(text(m.preview.clone()).font(mono(12.0)).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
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
            .child(el().w_full().h(34.0).center().border_sides([1.0, 0.0, 0.0, 0.0], ui.border).child(small(ui, "Select a message to read it.")));
    };
    let message = &messages[at];
    let payload = pane.payload(page, message, at);
    let (body, notes) = (&payload.0, &payload.1);
    let title = format!("#{} {} · {} · {}", message.index, if message.from_client { "from the client" } else { "from the site" }, message.opcode, size_label(message.length));
    let copied: Arc<str> = body.as_str().into();
    let as_hex = pane.view.message_hex;
    let mut top = col().w_full().px(14.0).pt(8.0).pb(8.0).gap(6.0).child(
        row().w_full().gap(4.0).center_y()
            .child(text(title).font(font(500.0, 12.0, 16.0)).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
            .child(choice(ui, "Text", !as_hex).on_press(move |s: &mut WinState| lens(s).view.message_hex = false))
            .child(choice(ui, "Hex", as_hex).on_press(move |s: &mut WinState| lens(s).view.message_hex = true))
            .child(copy_button(ui, "Copy", copied)),
    );
    for note in notes {
        top = top.child(small(ui, note.clone()).wrap());
    }
    let shown = memo(format!("{key}-payload"), (Rc::as_ptr(&payload) as usize, at, as_hex), || {
        text(body.as_str()).font(mono(12.0)).color(ui.text_primary).wrap_anywhere().selectable(true)
    });
    col().w_full().grow(1.0).min_h(0.0)
        .child(list)
        .child(el().w_full().h(1.0).fill(ui.border))
        .child(col().w_full().grow(1.2).min_h(0.0).child(top).child(el().w_full().h(1.0).fill(ui.border)).child(scrolling(ui, &format!("{key}-payload"), shown)))
}

/// The phases of an exchange as bars on one line of time, and under them when it began
/// and ended.
fn timing(ui: &Ui, phases: &[Phase], total: f64, facts: &[[String; 3]]) -> El {
    let ink = |name: &str| match name {
        "Blocked" => ui.text_muted,
        "Send" => ui.accent_blue,
        "Wait" => ui.accent_amber,
        "Receive" => ui.accent_green,
        _ => ui.accent_purple,
    };
    let mut bars = col().w_full().gap(2.0);
    for phase in phases {
        let mut track = row().grow(1.0).min_w(0.0).h(10.0).radius(3.0).fill(ui.bg_tertiary);
        if let Some(ms) = phase.ms.filter(|_| total > 0.0) {
            track = track
                .child(el().w_frac((phase.start / total) as f32).h_full())
                .child(el().w_frac((ms / total) as f32).min_w(2.0).h_full().radius(3.0).fill(ink(phase.name)));
        }
        let known = phase.ms.is_some();
        bars = bars.child(row().w_full().h(26.0).gap(14.0).center_y()
            .child(el().w(70.0).child(text(phase.name).font(font(500.0, 12.0, 16.0)).color(if known { ui.text_primary } else { ui.text_muted })))
            .child(track)
            .child(row().w(110.0).justify_end().child(text(phase.label()).font(mono(12.0)).color(if known { ui.text_primary } else { ui.text_muted }).selectable(true))));
    }
    bars = bars.child(row().w_full().h(30.0).gap(14.0).center_y().border_sides([1.0, 0.0, 0.0, 0.0], ui.border).mt(4.0)
        .child(el().w(70.0).child(text("Total").font(font(600.0, 12.0, 16.0)).color(ui.text_primary)))
        .child(el().grow(1.0))
        .child(row().w(110.0).justify_end().child(text(format!("{total:.1} ms")).font(mono(12.0)).color(ui.text_primary).selectable(true))));
    col().w_full().gap(22.0).selection_group(true)
        .child(bars)
        .child(tables(ui, &[Group { title: "On the proxy's clock".into(), rows: facts.to_vec(), empty: "" }]))
}
