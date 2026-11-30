//! The list on the left: the exchanges in the order they began, or as a tree of client,
//! host and exchange. Only the lines in sight are built, so a session of a hundred
//! thousand exchanges scrolls like one of ten.

use std::borrow::Cow;
use std::rc::Rc;

use rune::{Color, Cursor, El, GrowthSpec, Tx, col, el, row, text};

use crate::model::{Entry, Row, View};
use crate::theme::{self, Ui, font, mono, scroll};
use crate::window::{RunState, WinState, duration_label, outcome_ink, size_label, summary};

/// The height of a line of the list.
pub const ROW_H: f32 = 30.0;
/// The width of the list's pane.
pub const LIST_W: f32 = 600.0;
/// The key of the scrolling box, for whoever scrolls it.
pub const SCROLL_KEY: &str = "list-scroll";

/// The columns after the name, each with its width and whether it is set to the right.
const STATUS_W: f32 = 34.0;
const TOOK_W: f32 = 58.0;
const SIZE_W: f32 = 62.0;
const PROTO_W: f32 = 22.0;
/// The gutter the bookmark's star stands in.
const STAR_W: f32 = 12.0;
const METHOD_W: f32 = 58.0;

fn row_key(r: &Row) -> String {
    match r {
        Row::Client { key, .. } | Row::Host { key, .. } => key.clone(),
        Row::Entry { seq, .. } => format!("x{seq}"),
    }
}

/// The titles above the list, lined up with the lines' cells.
fn columns(s: &WinState, ui: &Ui) -> El {
    let title = |t: &str| text(t.to_uppercase()).font(font(500.0, 10.0, 14.0)).color(ui.text_muted);
    row().key("list-columns").w_full().h(26.0).pl(14.0).pr(16.0).gap(8.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .child(el().w(STAR_W))
        .child(el().w(METHOD_W).child(title("Method")))
        .child(el().grow(1.0).min_w(0.0).child(title(if s.view == View::Sequence { "URL" } else { "Path" })))
        .child(row().w(STATUS_W).child(title("Code")))
        .child(row().w(TOOK_W).justify_end().child(title("Time")))
        .child(row().w(SIZE_W).justify_end().child(title("Size")))
        .child(row().w(PROTO_W).justify_end().child(title("Via")))
}

/// What the list says when it has no line to show.
fn hint(s: &WinState) -> String {
    if s.model.len() > 0 {
        return "Nothing matches the filter.".to_string();
    }
    match s.run_state() {
        RunState::Recording if !s.status.address.is_empty() => {
            format!("Nothing recorded yet. Point a program at {} and its requests appear here.", s.status.address)
        }
        RunState::Recording => "Nothing recorded yet.".to_string(),
        RunState::Paused => "Recording is paused: what passes now is forwarded and not recorded.".to_string(),
        RunState::Stopped => "The proxy has stopped, and nothing is left to show.".to_string(),
        RunState::ReadOnly => "This session holds no exchanges, or they were cleared.".to_string(),
        RunState::Idle => "No session is open.".to_string(),
    }
}

/// The scrolling list of either view, under its column titles.
pub fn list(s: &WinState, ui: &Rc<Ui>) -> El {
    let rows = s.rows();
    let body = if rows.is_empty() {
        el().w_full().h_full().center().px(40.0)
            .child(text(hint(s)).font(font(400.0, 13.0, 19.0)).color(ui.text_muted).wrap().align(rune::Align::Center))
    } else {
        let (keys, build, row_ui) = (rows.clone(), rows.clone(), ui.clone());
        let content = col().key("list-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
            rows.len(),
            ROW_H,
            move |_: &WinState, i| keys.get(i).map_or(Cow::Borrowed(""), |r| Cow::Owned(row_key(r))),
            move |s: &WinState, i| build.get(i).map_or_else(el, |r| line(s, &row_ui, r)),
        );
        let at = s.scroll.clone();
        scroll(ui, col().key(SCROLL_KEY).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).child(content))
            .on_scroll_offset(move |pos| at.set([pos.offset[1], pos.viewport[1]]))
    };
    col().w_full().h_full()
        .child(columns(s, ui))
        .child(el().w_full().grow(1.0).min_h(0.0).child(body))
}

/// A client or a host of the structure view: a line that folds what is under it.
fn node(ui: &Ui, key: &str, label: &str, count: usize, open: bool, depth: u8) -> El {
    let toggle = key.to_string();
    row().w_full().h(ROW_H).pl(14.0 + depth as f32 * 16.0).pr(16.0).gap(8.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .fill(if depth == 0 { ui.bg_secondary } else { Color::TRANSPARENT })
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.04))
        .on_press(move |s: &mut WinState| s.model.toggle(&toggle))
        .child(el().w(STAR_W).child(text(if open { "▾" } else { "▸" }).font(font(400.0, 11.0, 14.0)).color(ui.text_muted)))
        .child(text(label.to_string()).font(if depth == 0 { font(600.0, 12.5, 18.0) } else { mono(12.0) }).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
        .child(text(count.to_string()).font(font(400.0, 11.0, 14.0)).color(ui.text_muted))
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

/// One exchange or tunnel.
fn exchange(s: &WinState, ui: &Ui, e: &Entry, depth: u8) -> El {
    let seq = e.seq;
    let mark = s.model.marks().entries.get(&seq);
    let (bookmarked, struck) = (mark.is_some_and(|m| m.bookmark), mark.is_some_and(|m| m.strike));
    let highlight = mark.and_then(|m| m.highlight.as_deref()).map(|colour| ui.highlight(colour));
    let selected = s.selected == Some(seq) || s.also.contains(&seq);
    let ink = outcome_ink(ui, e);
    // Under its host a line says the path; standing alone it says where it went too.
    let name = if s.view == View::Structure || e.proto == "tunnel" {
        e.path.clone()
    } else {
        format!("{}{}", e.host, e.path)
    };
    let name_len = name.len();
    let mut name = text(name).font(mono(12.0)).color(ui.text_primary).truncate().grow(1.0).min_w(0.0);
    if struck {
        name = name.strike(0, name_len, None);
    }
    let muted = |t: String| text(t).font(font(400.0, 11.5, 14.0)).color(ui.text_muted);
    let took = e.took_ms.map_or(String::new(), duration_label);
    let size = if e.in_flight { String::new() } else { size_label(e.res_bytes) };
    let cells = row().w_full().h_full().gap(8.0).center_y().opacity(if struck { 0.42 } else { 1.0 })
        .child(el().w(STAR_W).child(text(if bookmarked { "★" } else { "" }).font(font(400.0, 11.0, 14.0)).color(ui.accent_amber)))
        .child(el().w(METHOD_W).child(text(e.method.clone()).font(mono(11.5)).color(ui.text_muted)))
        .child(name)
        .child(row().w(STATUS_W).child(text(status_text(e, s.model.stopped())).font(font(600.0, 11.5, 14.0)).color(ink)))
        .child(row().w(TOOK_W).justify_end().child(muted(took)))
        .child(row().w(SIZE_W).justify_end().child(muted(size)))
        .child(row().w(PROTO_W).justify_end().child(muted(if e.ws { "ws".to_string() } else if e.proto == "tunnel" { String::new() } else { e.proto_short().to_string() })));

    // Flat lines with a hairline between them, as the app's lists: no boxes. The highlight
    // is a wash over the line and an edge at its start.
    let fill = match (selected, highlight) {
        (true, _) => ui.accent_blue.alpha(0.20),
        (false, Some(colour)) => colour.alpha(0.10),
        (false, None) => Color::TRANSPARENT,
    };
    let mut line = row().w_full().h(ROW_H).pl(14.0 + depth as f32 * 16.0).pr(16.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .fill(fill)
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.03))
        .help(format!("{} · {} · {}", summary(e, s.model.stopped()), e.client, e.start))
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
fn line(s: &WinState, ui: &Ui, r: &Row) -> El {
    match r {
        Row::Client { key, label, count, open } => node(ui, key, label, *count, *open, 0),
        Row::Host { key, host, count, open } => node(ui, key, host, *count, *open, 1),
        Row::Entry { seq, depth } => s.model.entry(*seq).map_or_else(el, |e| exchange(s, ui, e, *depth)),
    }
}
