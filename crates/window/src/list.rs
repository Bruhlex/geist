//! The list: the exchanges in the order they began, or as a tree of client, host and
//! exchange. Only the lines in sight are built, so a session of a hundred thousand
//! exchanges scrolls like one of ten.
//!
//! Its columns are the window's layout: which are shown and how wide is chosen in the
//! header (a right-click, a drag of a column's edge), and remembered.

use std::borrow::Cow;
use std::rc::Rc;

use rune::{Align, Color, Cursor, El, GrowthSpec, Key, KeyEvent, Side, Span, Tx, col, el, icon, row, text, text_input};

use crate::find::{HIT_CAP, Place};
use crate::layout::{COL_GAP, CellAlign, Col};
use crate::layout_ui::{self, Handle};
use crate::model::{Entry, Row, View};
use crate::parts::{self, GRIP};
use crate::theme::{self, CELL_CLEAR, CELL_INSET, R_M, SetIn, Ui, scroll};
use crate::window::{FIND_KEY, Find, RunState, WinState, duration_label, outcome_ink, size_label, summary};

/// The height of a line of the list.
pub const ROW_H: f32 = 26.0;
/// The key of the scrolling box, for whoever scrolls it.
pub const SCROLL_KEY: &str = "list-scroll";
/// The key of the header's button for the columns: their menu opens under it.
const COLUMNS_KEY: &str = "list-columns-button";

/// The gutter before the columns: the bookmark's star, and the mark of what the rules did
/// (an exchange a rule touched, or one that a breakpoint holds).
const STAR_W: f32 = 12.0;
const RULE_W: f32 = 12.0;
/// What a line keeps free at its end: the scroll bar's room, and in the header the button.
const TAIL_W: f32 = 26.0;

fn row_key(r: &Row) -> String {
    match r {
        Row::Client { key, .. } | Row::Host { key, .. } => key.clone(),
        Row::Entry { seq, .. } => format!("x{seq}"),
    }
}

/// How far a line of the list stands in, `depth` steps down the tree.
fn indent(depth: u8) -> f32 {
    8.0 + depth as f32 * 16.0
}

/// How deep the exchanges stand in the structure view: under a client and a host.
const ENTRY_DEPTH: u8 = 2;

/// The columns a list `width` wide shows, each with its width: what is switched on, as far
/// as it fits beside the path.
fn fitted(s: &WinState, width: f32) -> Vec<(Col, f32)> {
    let depth = if s.view == View::Structure { ENTRY_DEPTH } else { 0 };
    let room = if width > 0.0 { (width - indent(depth) - STAR_W - RULE_W - TAIL_W).max(1.0) } else { 0.0 };
    s.layout.columns.fitted(room)
}

/// Where the edges of a column stand in the box of its cell, from the box's left and in
/// from its right. The box is the column's width and the gap between two columns; the
/// edge is the hairline in the header. A column left of the path is resized by its right
/// edge, whose grip is pinned to the box's right: the hairline's inner side stands
/// `(GRIP + 1) / 2` in. A column right of the path is resized by its left edge, the same
/// way round. On a side where a column has no grip, its neighbour's hairline is the edge,
/// `(GRIP - 1) / 2` outside the box; the gutter before the first column and the end of the
/// line after the last stand where such a hairline would.
fn edges(col: Col) -> (f32, f32) {
    let (own, neighbour) = ((GRIP + 1.0) / 2.0, -(GRIP - 1.0) / 2.0);
    let left = if col.before_path() || col == Col::Path { neighbour } else { own };
    let right = if col.before_path() { own } else { neighbour };
    (left, right)
}

/// What a cell keeps free inside its box, on its left and on its right, by where the
/// column's content stands: [`CELL_INSET`] from the edge it is aligned to, at least
/// [`CELL_CLEAR`] from the other; a tag in the middle keeps as much from both. The title
/// and every line's cell are the same box, so the two line up.
pub fn insets(col: Col) -> (f32, f32) {
    let (left, right) = edges(col);
    match col.align() {
        CellAlign::Start => (left + CELL_INSET, right + CELL_CLEAR),
        CellAlign::Middle => (left + CELL_CLEAR, right + CELL_CLEAR),
        CellAlign::End => (left + CELL_CLEAR, right + CELL_INSET),
    }
}

/// Whether the Host column is among the columns shown: switched on and with room beside the
/// path. Where it has none, the path says the host again.
fn shows_host(shown: &[(Col, f32)]) -> bool {
    shown.iter().any(|(col, _)| *col == Col::Host)
}

/// One cell of a column, in the header and in every line: as wide as the column with the
/// gap between two columns, `content` placed in it by [`insets`]. The path takes what is
/// left.
fn cell(col: Col, width: f32, content: El) -> El {
    let (left, right) = insets(col);
    let cell = row().h_full().pl(left).pr(right).center_y();
    let cell = if col == Col::Path { cell.grow(1.0).min_w(0.0) } else { cell.w(width + COL_GAP) };
    let cell = match col.align() {
        CellAlign::Start => cell,
        CellAlign::Middle => cell.justify_center(),
        CellAlign::End => cell.justify_end(),
    };
    // What is too long for its cell is cut there, not drawn over the next.
    cell.child(content.shrink().min_w(0.0))
}

/// The titles above the list, lined up with the cells of the lines that are exchanges: in
/// the structure view those stand in, under their client and host. The edge of a column
/// is dragged to resize it; a right-click chooses which columns there are.
fn columns(s: &WinState, ui: &Ui, shown: &[(Col, f32)]) -> El {
    let title = |t: &str| text(t.to_uppercase()).set_in(theme::caption()).color(ui.text_muted).truncate();
    let mut head = row().key("list-columns").w_full().h(26.0).pl(indent(if s.view == View::Structure { ENTRY_DEPTH } else { 0 })).center_y()
        .fill(ui.bg_secondary).border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .role("row").label("Columns").help("Right-click to choose the columns. Drag the edge of a column to resize it")
        .on_secondary_press(|s: &mut WinState, at, _: &mut Tx| s.columns_menu = Some(Some(at)))
        .child(el().w(STAR_W + RULE_W));
    for &(col, width) in shown {
        let name = match col {
            Col::Path if s.view == View::Sequence && !shows_host(shown) => "URL",
            col => col.title(),
        };
        let mut one = cell(col, width, title(name)).key(format!("list-column-{}", col.title().to_ascii_lowercase()));
        if col != Col::Path {
            // Left of the path a column ends at its right edge; right of it, it begins at its left.
            let grip = layout_ui::grip(s, ui, Handle::Column(col));
            one = one.child(if col.before_path() { grip.pin(None, Some(0.0), Some(0.0), Some(0.0)) } else { grip.pin(Some(0.0), Some(0.0), None, Some(0.0)) });
        }
        head = head.child(one);
    }
    let open = s.columns_menu.is_some();
    head.child(el().w(TAIL_W).h_full().center().child(parts::icon_button(ui, &parts::COLUMNS, "Choose the columns").key(COLUMNS_KEY)
        .fill(if open { ui.selected() } else { Color::TRANSPARENT })
        .on_press(move |s: &mut WinState| s.columns_menu = if open { None } else { Some(None) })))
}

/// The menu of the list's columns: each one on or off, and back to how they come.
pub fn columns_menu(s: &WinState, ui: &Rc<Ui>, at: Option<rune::PointerPress>, width: f32) -> Vec<El> {
    let mut menu = parts::menu_surface(ui, "columns-menu", 228.0).role("menu").label("Columns")
        .modal(true, |s: &mut WinState| s.columns_menu = None)
        .child(el().h(24.0).px(10.0).center_y().child(parts::section_title(ui, "Columns")));
    // A column that is on and has no room beside the path says so, where it was switched on.
    let fitted = fitted(s, width);
    for col in Col::ALL.into_iter().filter(|col| *col != Col::Path) {
        let on = s.layout.columns.is_on(col);
        let note = if on && !fitted.iter().any(|(have, _)| *have == col) { "no room" } else { "" };
        let mut item = parts::menu_check(ui, col.says(), on, note).key(format!("columns-menu-{}", col.title().to_ascii_lowercase()))
            .on_press(move |s: &mut WinState| s.toggle_column(col));
        if !note.is_empty() {
            item = item.help("The list is too narrow to show it beside the path: widen the list, or switch another column off");
        }
        menu = menu.child(item);
    }
    menu = menu.child(parts::menu_rule(ui))
        .child(parts::menu_item(ui, "Reset columns", "", s.layout.columns != Default::default()).key("columns-menu-reset").on_press(|s: &mut WinState| s.reset_columns()));
    match at {
        Some(at) => theme::at_pointer(menu, "columns-menu", at).into(),
        None => vec![menu.anchored(COLUMNS_KEY, Side::Bottom, Align::End, 4.0)],
    }
}

/// What the list says when it has no line to show: what is the case, and what to do.
fn hint(s: &WinState) -> (&'static str, String) {
    if s.model.len() > 0 {
        return ("Nothing matches the filter", "No exchange of this session matches what the filter says. Clear the filter to see them all.".to_string());
    }
    match s.run_state() {
        RunState::Recording if !s.status.address.is_empty() => {
            ("Nothing recorded yet", format!("Point a program at {} and its requests appear here.", s.status.address))
        }
        RunState::Recording => ("Nothing recorded yet", String::new()),
        RunState::Paused => ("Recording is paused", "What passes now is forwarded and not recorded. Resume to record again.".to_string()),
        RunState::Stopped => ("The proxy has stopped", "Nothing is left to show.".to_string()),
        RunState::ReadOnly => ("No exchanges", "This session holds no exchanges, or they were cleared.".to_string()),
        RunState::Idle => ("No session is open", "Menu, Open session… shows a recorded one; Menu, Start proxy records a new one.".to_string()),
    }
}

/// The scrolling list of either view, under its column titles, `width` wide in this frame.
pub fn list(s: &WinState, ui: &Rc<Ui>, width: f32) -> El {
    let rows = s.rows();
    let shown = Rc::new(fitted(s, width));
    let body = if rows.is_empty() {
        let (title, says) = hint(s);
        let filtered = s.model.len() > 0;
        let action = filtered.then(|| row().child(theme::tool_button(ui, "Clear the filter", false).key("list-clear-filter").on_press(|s: &mut WinState| s.filter = rune::TextEdit::new(""))));
        col().w_full().h_full().child(parts::empty(ui, if filtered { &parts::FILTER } else { &parts::TRAY }, title, says, action))
    } else {
        let (keys, build, row_ui, cells) = (rows.clone(), rows.clone(), ui.clone(), shown.clone());
        let content = col().key("list-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
            rows.len(),
            ROW_H,
            move |_: &WinState, i| keys.get(i).map_or(Cow::Borrowed(""), |r| Cow::Owned(row_key(r))),
            move |s: &WinState, i| build.get(i).map_or_else(el, |r| line(s, &row_ui, r, &cells)),
        );
        let at = s.scroll.clone();
        scroll(ui, col().key(SCROLL_KEY).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).child(content))
            .on_scroll_offset(move |pos| at.set([pos.offset[1], pos.viewport[1]]))
    };
    // The two views are two lists: a row of the one does not travel to its place in the other.
    theme::swapped(format!("list-{:?}", s.view), col().w_full().grow(1.0).min_h(0.0)
        .child(columns(s, ui, &shown))
        .child(el().w_full().grow(1.0).min_h(0.0).child(body)))
}

/// The height of one hit in Find's panel.
const HIT_H: f32 = 26.0;

/// What is said beside Find's field.
fn find_says(find: &Find) -> String {
    let n = find.hits.len();
    match (find.done(), n) {
        _ if find.query.text.is_empty() => String::new(),
        (false, 0) => "searching…".to_string(),
        (false, n) => format!("{n} so far…"),
        (true, 0) => "nothing found".to_string(),
        (true, _) if find.capped => format!("the first {},{:03} hits; there are more", HIT_CAP / 1000, HIT_CAP % 1000),
        (true, 1) => "1 hit".to_string(),
        (true, n) => format!("{n} hits"),
    }
}

/// One hit: where it is, in which exchange, and the line it is in.
fn hit_line(s: &WinState, ui: &Ui, at: usize) -> El {
    let Some((find, hit)) = s.find.as_ref().and_then(|find| find.hits.get(at).map(|hit| (find, hit))) else { return el() };
    let (tag, ink) = match hit.place {
        Place::Url => ("URL", ui.text_secondary),
        Place::RequestHeader => ("REQ HEAD", ui.accent_purple),
        Place::RequestBody => ("REQ BODY", ui.accent_purple),
        Place::ResponseHeader => ("RES HEAD", ui.accent_green),
        Place::ResponseBody => ("RES BODY", ui.accent_green),
        Place::WebSocket => ("WS", ui.accent_light),
    };
    let of = s.model.entry(hit.seq).map_or_else(|| format!("exchange {}", hit.seq), |e| format!("exchange {} · {} {}", hit.seq, e.method, e.url));
    row().w_full().h(HIT_H).pl(12.0).pr(TAIL_W).gap(8.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border.alpha(0.6))
        .fill(if find.at == Some(at) { ui.selected() } else { Color::TRANSPARENT })
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.035))
        .help(format!("{} · {of}", hit.place.title()))
        .on_press(move |s: &mut WinState| s.open_hit(at))
        .child(row().w(40.0).justify_end().child(text(hit.seq.to_string()).set_in(theme::data_small()).color(ui.text_muted)))
        .child(el().w(62.0).child(text(tag).set_in(theme::caption()).color(ink)))
        .child(text(hit.line.clone()).set_in(theme::data()).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
}

/// Find, under the list: the field, and what was found in the whole session, the newest
/// exchange first. A press on a hit selects its exchange and opens the tab the hit is in.
/// The caller gives it its height.
pub fn find_panel(ui: &Rc<Ui>, find: &Find) -> El {
    let field = row().key("find").h(theme::FIELD_H).grow(1.0).min_w(0.0).px(9.0).gap(7.0).center_y().radius(R_M).no_window_drag()
        .fill(ui.bg_primary).border(1.0, ui.border_subtle).hover_border(ui.accent.alpha(0.7))
        .child(icon(&parts::SEARCH, 13.0).color(ui.text_muted))
        .child(text_input(&find.query, theme::body()).single_line().key(FIND_KEY).grow(1.0).min_w(0.0).h(18.0)
            .cursor(Cursor::Text).color(theme::ink())
            .placeholder("Find in URLs, headers, bodies and WebSocket messages", ui.text_faint).label("Find")
            .on_edit(|s: &mut WinState| match &mut s.find {
                Some(find) => &mut find.query,
                None => &mut s.compose.scratch,
            })
            .on_input_change(|s: &mut WinState, _: &mut Tx| s.find_changed())
            // Enter goes from hit to hit; Escape closes.
            .on_submit(|s: &mut WinState, _: &mut Tx| s.next_hit())
            .on_input_key(|s: &mut WinState, event: &KeyEvent, _: &mut Tx| {
                if event.key == Key::Escape {
                    s.close_find();
                    return true;
                }
                false
            }));
    let case = theme::tool_button(ui, "Aa", find.case_sensitive).key("find-case").px(8.0)
        .role("checkbox").checked(find.case_sensitive).label("Match case").help("Tell capitals and small letters apart")
        .on_press(|s: &mut WinState| s.toggle_find_case());
    let close = parts::icon_button(ui, &parts::CLOSE, "Close (Esc)").key("find-close").label("Close Find")
        .on_press(|s: &mut WinState| s.close_find());
    let head = row().w_full().h(42.0).pl(12.0).pr(8.0).gap(8.0).center_y()
        .child(field)
        .child(case)
        .child(text(find_says(find)).set_in(theme::small()).color(ui.text_muted))
        .child(close);
    let body = if find.hits.is_empty() {
        let (title, hint) = match (find.query.text.is_empty(), find.done()) {
            (true, _) => ("Find in the whole session", "Every URL, every header line, both bodies as the viewers show them (decoded), and every WebSocket message."),
            (false, false) => ("Searching…", ""),
            (false, true) => ("Nothing found", "Nothing in this session holds that."),
        };
        col().w_full().h_full().child(parts::empty(ui, &parts::SEARCH, title, hint, None))
    } else {
        let row_ui = ui.clone();
        let lines = col().key("find-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
            find.hits.len(),
            HIT_H,
            |_: &WinState, i| Cow::Owned(format!("hit{i}")),
            move |s: &WinState, i| hit_line(s, &row_ui, i),
        );
        scroll(ui, col().key("find-scroll").pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).child(lines))
    };
    col().key("find-panel").transition(rune::Transition::none()).w_full().fill(ui.bg_secondary)
        .child(head)
        .child(parts::rule(ui))
        .child(el().w_full().grow(1.0).min_h(0.0).fill(ui.bg_primary).child(body))
}

/// A client or a host of the structure view: a line that folds what is under it. A client
/// that is a device (a WireGuard peer) has the device's mark before its name.
/// What a client node is marked as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    None,
    /// A WireGuard device.
    Device,
    /// The browser the proxy launched.
    Browser,
}

impl Mark {
    fn of(device: bool, browser: bool) -> Mark {
        match (device, browser) {
            (true, _) => Mark::Device,
            (false, true) => Mark::Browser,
            (false, false) => Mark::None,
        }
    }
}

fn node(ui: &Ui, key: &str, label: &str, count: usize, open: bool, depth: u8, mark: Mark) -> El {
    let toggle = key.to_string();
    let mut line = row().w_full().h(ROW_H).pl(indent(depth)).pr(TAIL_W).gap(6.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border.alpha(0.6))
        .fill(if depth == 0 { ui.bg_secondary } else { Color::TRANSPARENT })
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.04))
        .on_press(move |s: &mut WinState| s.model.toggle(&toggle))
        .child(el().w(STAR_W + 2.0).center().child(icon(if open { &parts::CHEVRON_DOWN } else { &parts::CHEVRON_RIGHT }, 12.0).color(ui.text_muted)));
    match mark {
        Mark::Device => line = line.help(format!("{label}: a device that joined through WireGuard")).child(icon(&parts::DEVICE, 13.0).color(ui.text_secondary)),
        Mark::Browser => line = line.help("The browser the proxy launched (Menu, Open a browser through the proxy…): its TLS came without CONNECT, its QUIC to the HTTP/3 listener").child(icon(&parts::GLOBE, 13.0).color(ui.text_secondary)),
        Mark::None => {}
    }
    line.child(text(label.to_string()).set_in(if depth == 0 { theme::label_strong() } else { theme::data() }).color(if depth == 0 { ui.text_primary } else { ui.text_secondary }).truncate().grow(1.0).min_w(0.0))
        .child(el().h(16.0).px(6.0).center().radius(8.0).fill(theme::ink().alpha(0.06)).child(text(count.to_string()).set_in(theme::data_small()).color(ui.text_muted)))
}

/// What stands in the status column.
fn status_text(e: &Entry, stopped: bool) -> String {
    match e.status {
        Some(status) => status.to_string(),
        None if e.in_flight && stopped => "cut".to_string(),
        None if e.in_flight => "…".to_string(),
        None if e.outcome.starts_with("failed") => "ERR".to_string(),
        None => "—".to_string(),
    }
}

impl WinState {
    /// The media type the response of exchange `seq` says it is, without its parameters;
    /// empty when it says none. Read from the exchange's record the first time a line asks,
    /// and only for one that has ended: what is in flight may not have its head yet.
    fn content_type(&self, e: &Entry) -> String {
        if e.in_flight || e.proto == "tunnel" {
            return String::new();
        }
        if let Some(have) = self.content_types.borrow().get(&e.seq) {
            return have.clone();
        }
        let read = geist_core::session::Session::open(self.model.dir()).and_then(|reader| reader.raw(e.seq)).ok().and_then(|raw| {
            raw.res_headers.iter().find(|header| header.name.eq_ignore_ascii_case("content-type")).map(|header| String::from_utf8_lossy(&header.value).split(';').next().unwrap_or_default().trim().to_ascii_lowercase())
        });
        let read = read.unwrap_or_default();
        self.content_types.borrow_mut().insert(e.seq, read.clone());
        read
    }
}

/// The time of day of an RFC 3339 stamp, to the millisecond: `10:14:02.150`.
fn time_of_day(stamp: &str) -> &str {
    stamp.get(11..23).filter(|time| time.is_char_boundary(time.len())).or_else(|| stamp.get(11..19)).unwrap_or(stamp)
}

/// One exchange or tunnel.
fn exchange(s: &WinState, ui: &Ui, e: &Entry, depth: u8, shown: &[(Col, f32)]) -> El {
    let seq = e.seq;
    let mark = s.model.marks().entries.get(&seq);
    let (bookmarked, struck) = (mark.is_some_and(|m| m.bookmark), mark.is_some_and(|m| m.strike));
    let highlight = mark.and_then(|m| m.highlight.as_deref()).map(|colour| ui.highlight(colour));
    let selected = s.selected == Some(seq) || s.also.contains(&seq);
    let stopped = s.model.stopped();
    let quiet = |t: String| text(t).set_in(theme::small()).color(ui.text_muted).truncate();
    let number = |t: String| text(t).set_in(theme::data_small()).color(ui.text_secondary);
    // What the rules did to it: held now (which counts for more), or touched by a rule.
    let held = s.model.held(seq).filter(|_| s.proxy().is_some());
    let ruled = match held {
        Some(mark) => el().w(RULE_W).h(ROW_H).center().key(format!("held-mark-{seq}")).child(crate::rules_view::pause_mark(ui))
            .help(format!("Held at a breakpoint, at its {}: select it to change it and let it go on", mark.phase.as_str())),
        None if !e.rules.is_empty() => {
            // Each rule with what it is now, where the proxy has said what its rules are.
            let lines: Vec<String> = e.rules.iter().map(|id| match s.rules.describe_id(id) {
                Some(what) => format!("{id} · {what}"),
                None => id.clone(),
            }).collect();
            let note = if s.rules.known.is_some() { " (the rules as they are now)" } else { "" };
            el().w(RULE_W).h(ROW_H).center().key(format!("rule-mark-{seq}")).child(crate::rules_view::rule_mark(ui))
                .help(format!("Touched by {}{note}:\n{}", if lines.len() == 1 { "a rule" } else { "rules" }, lines.join("\n")))
        }
        None => el().w(RULE_W),
    };
    let star = if bookmarked { el().w(STAR_W).center().child(icon(&parts::STAR, 11.0).color(ui.accent_amber)) } else { el().w(STAR_W) };
    let mut cells = row().w_full().h_full().center_y().opacity(if struck { 0.42 } else { 1.0 }).child(star).child(ruled);
    for &(col, width) in shown {
        let inner = match col {
            Col::Seq => number(seq.to_string()).color(ui.text_muted),
            Col::Start => text(time_of_day(&e.start).to_string()).set_in(theme::data_small()).color(ui.text_muted).truncate(),
            Col::Method => parts::method_word(ui, &e.method),
            Col::Host => text(e.host.clone()).set_in(theme::data_small()).color(ui.text_secondary).truncate(),
            Col::Path => {
                // Under its host, or beside the Host column, a line says the path; standing
                // alone it says where it went too, in a quieter ink.
                let host = if s.view == View::Structure || e.proto == "tunnel" || shows_host(shown) { "" } else { e.host.as_str() };
                let name = format!("{host}{}", e.path);
                let len = name.len();
                let mut spans = Vec::new();
                if !host.is_empty() && len > host.len() {
                    spans.push(Span::new(0, host.len()).color(ui.text_secondary));
                }
                let mut name = text(name).set_in(theme::data()).color(if selected { theme::ink() } else { ui.text_primary }).truncate().grow(1.0).min_w(0.0);
                if !spans.is_empty() {
                    name = name.spans(spans);
                }
                if struck { name.strike(0, len, None) } else { name }
            }
            Col::Status => {
                let word = status_text(e, stopped);
                // A success is a quiet word; everything else has a ground to be found by.
                let loud = e.status.is_none_or(|status| !(200..300).contains(&status)) && word != "—" && word != "…";
                parts::status_tag(&word, outcome_ink(ui, e), loud)
            }
            Col::Type => quiet(s.content_type(e)),
            Col::Time => number(e.took_ms.map_or(String::new(), duration_label)),
            Col::Size => number(if e.in_flight { String::new() } else { size_label(e.res_bytes) }),
            Col::Sent => number(if e.req_bytes == 0 { String::new() } else { size_label(e.req_bytes) }),
            Col::Via => quiet(if e.ws { "ws".to_string() } else if e.proto == "tunnel" { String::new() } else { e.proto_short().to_string() }),
            // The program, else the device, else the address.
            Col::Client => quiet(e.process.clone().or_else(|| e.peer.clone()).unwrap_or_else(|| e.client.clone())),
            Col::Identity => quiet(e.identity.clone()),
        };
        cells = cells.child(cell(col, width, inner));
    }

    // Flat lines with a hairline between them, as the app's lists: no boxes. A highlight is
    // an edge at the line's start and a faint wash over it; the selection is the accent's
    // wash, more than twice as strong, and has no edge of its own: it keeps the highlight's. So
    // the two are told apart on one line, the pink highlight from the pink selection too.
    let fill = match (selected, highlight) {
        (true, _) => ui.selected(),
        (false, Some(colour)) => colour.alpha(theme::HIGHLIGHT_WASH),
        (false, None) => Color::TRANSPARENT,
    };
    let mut line = row().w_full().h(ROW_H).pl(indent(depth)).pr(TAIL_W).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border.alpha(0.6))
        .fill(fill)
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.035))
        .help(match e.rules.as_slice() {
            [] => format!("{} · {} · {}", summary(e, stopped), e.client, e.start),
            rules => format!("{} · {} · {} · rules: {}", summary(e, stopped), e.client, e.start, rules.join(", ")),
        })
        // With the command key a row joins or leaves the selection, with shift everything
        // up to it joins: several can be repeated at once.
        .on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
            let mods = tx.mods();
            if mods.cmd {
                s.toggle_selected(seq);
            } else if mods.shift {
                s.select_through(seq);
            } else {
                s.select(Some(seq));
            }
        })
        // The menu is of what is selected; a row that is not becomes the selection first.
        .on_secondary_press(move |s: &mut WinState, at, _: &mut Tx| {
            if !s.selection().contains(&seq) {
                s.select(Some(seq));
            }
            s.context = Some(at);
        })
        .child(cells);
    if let Some(colour) = highlight {
        line = line.child(el().pin(Some(0.0), Some(0.0), None, Some(0.0)).w(3.0).fill(colour));
    }
    line
}

/// One line of the list.
fn line(s: &WinState, ui: &Ui, r: &Row, shown: &[(Col, f32)]) -> El {
    match r {
        Row::Client { key, label, count, open, device, browser } => node(ui, key, label, *count, *open, 0, Mark::of(*device, *browser)),
        Row::Host { key, host, count, open } => node(ui, key, host, *count, *open, 1, Mark::None),
        Row::Entry { seq, depth } => s.model.entry(*seq).map_or_else(el, |e| exchange(s, ui, e, *depth, shown)),
    }
}
