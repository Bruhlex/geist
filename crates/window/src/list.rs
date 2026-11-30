//! The list on the left: the exchanges in the order they began, or as a tree of client,
//! host and exchange. Only the lines in sight are built, so a session of a hundred
//! thousand exchanges scrolls like one of ten.

use std::borrow::Cow;
use std::rc::Rc;

use rune::{Color, Cursor, El, GrowthSpec, Key, KeyEvent, Tx, col, el, row, text, text_input};

use crate::find::{HIT_CAP, Place};
use crate::model::{Entry, Row, View};
use crate::theme::{self, Ui, font, mono, scroll};
use crate::window::{FIND_KEY, Find, RunState, WinState, duration_label, outcome_ink, size_label, summary};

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
/// The gutter of what the rules did: the mark of an exchange a rule touched, or of one
/// that a breakpoint holds.
const RULE_W: f32 = 10.0;
const METHOD_W: f32 = 58.0;

fn row_key(r: &Row) -> String {
    match r {
        Row::Client { key, .. } | Row::Host { key, .. } => key.clone(),
        Row::Entry { seq, .. } => format!("x{seq}"),
    }
}

/// How far a line of the list stands in, `depth` steps down the tree.
fn indent(depth: u8) -> f32 {
    14.0 + depth as f32 * 16.0
}

/// How deep the exchanges stand in the structure view: under a client and a host.
const ENTRY_DEPTH: u8 = 2;

/// The titles above the list, lined up with the cells of the lines that are exchanges: in
/// the structure view those stand in, under their client and host.
fn columns(s: &WinState, ui: &Ui) -> El {
    let title = |t: &str| text(t.to_uppercase()).font(font(500.0, 10.0, 14.0)).color(ui.text_muted);
    row().key("list-columns").w_full().h(26.0).pl(indent(if s.view == View::Structure { ENTRY_DEPTH } else { 0 })).pr(16.0).gap(8.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .child(el().w(STAR_W))
        .child(el().w(RULE_W))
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
    // The two views are two lists: a row of the one does not travel to its place in the other.
    theme::swapped(format!("list-{:?}", s.view), col().w_full().grow(1.0).min_h(0.0)
        .child(columns(s, ui))
        .child(el().w_full().grow(1.0).min_h(0.0).child(body)))
}

/// The height of Find's panel under the list, and of one hit in it.
const FIND_H: f32 = 264.0;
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
        Place::Url => ("URL", ui.text_primary),
        Place::RequestHeader => ("REQ HEAD", ui.accent_blue),
        Place::RequestBody => ("REQ BODY", ui.accent_blue),
        Place::ResponseHeader => ("RES HEAD", ui.accent_green),
        Place::ResponseBody => ("RES BODY", ui.accent_green),
        Place::WebSocket => ("WS", ui.accent_purple),
    };
    let of = s.model.entry(hit.seq).map_or_else(|| format!("exchange {}", hit.seq), |e| format!("exchange {} · {} {}", hit.seq, e.method, e.url));
    row().w_full().h(HIT_H).pl(14.0).pr(16.0).gap(8.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .fill(if find.at == Some(at) { ui.accent_blue.alpha(0.20) } else { Color::TRANSPARENT })
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.03))
        .help(format!("{} · {of}", hit.place.title()))
        .on_press(move |s: &mut WinState| s.open_hit(at))
        .child(row().w(40.0).justify_end().child(text(hit.seq.to_string()).font(mono(11.5)).color(ui.text_muted)))
        .child(el().w(62.0).child(text(tag).font(font(600.0, 9.5, 14.0)).color(ink)))
        .child(text(hit.line.clone()).font(mono(12.0)).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
}

/// Find, under the list: the field, and what was found in the whole session, the newest
/// exchange first. A press on a hit selects its exchange and opens the tab the hit is in.
pub fn find_panel(ui: &Rc<Ui>, find: &Find) -> El {
    let field = row().key("find").h(28.0).grow(1.0).min_w(0.0).px(10.0).center_y().radius(5.0).no_window_drag()
        .fill(ui.bg_primary).border(1.0, ui.border_subtle).hover_border(ui.accent_blue)
        .child(text_input(&find.query, font(400.0, 12.5, 18.0)).single_line().key(FIND_KEY).grow(1.0).min_w(0.0).h(18.0)
            .cursor(Cursor::Text).color(theme::ink())
            .placeholder("Find in URLs, headers, bodies and WebSocket messages", ui.text_muted).label("Find")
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
    let case = el().key("find-case").h(26.0).px(8.0).center().radius(5.0)
        .fill(if find.case_sensitive { ui.accent_blue.alpha(0.22) } else { ui.bg_tertiary })
        .border(1.0, if find.case_sensitive { ui.accent_blue } else { ui.border })
        .hover(theme::ink().alpha(0.05)).cursor(Cursor::Pointer)
        .role("checkbox").checked(find.case_sensitive).label("Match case").help("Tell capitals and small letters apart")
        .on_press(|s: &mut WinState| s.toggle_find_case())
        .child(text("Aa").font(font(500.0, 12.0, 16.0)).color(if find.case_sensitive { theme::ink() } else { ui.text_muted }));
    let close = el().key("find-close").size(26.0, 26.0).center().radius(5.0).hover(theme::ink().alpha(0.08))
        .cursor(Cursor::Pointer).role("button").label("Close Find").help("Close (Esc)")
        .on_press(|s: &mut WinState| s.close_find())
        .child(text("×").font(font(500.0, 14.0, 16.0)).color(ui.text_muted));
    let head = row().w_full().h(42.0).pl(14.0).pr(10.0).gap(8.0).center_y()
        .child(field)
        .child(case)
        .child(text(find_says(find)).font(font(400.0, 11.5, 14.0)).color(ui.text_muted))
        .child(close);
    let body = if find.hits.is_empty() {
        let hint = match (find.query.text.is_empty(), find.done()) {
            (true, _) => "The whole session is searched: every URL, every header line, both bodies as the viewers show them (decoded), and every WebSocket message.",
            (false, false) => "Searching…",
            (false, true) => "Nothing in this session holds that.",
        };
        el().w_full().h_full().center().px(40.0)
            .child(text(hint).font(font(400.0, 12.5, 18.0)).color(ui.text_muted).wrap().align(rune::Align::Center))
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
    col().key("find-panel").transition(rune::Transition::none()).w_full().h(FIND_H).fill(ui.bg_secondary).border_sides([1.0, 0.0, 0.0, 0.0], ui.border)
        .child(head)
        .child(el().w_full().h(1.0).fill(ui.border))
        .child(el().w_full().grow(1.0).min_h(0.0).fill(ui.bg_primary).child(body))
}

/// A client or a host of the structure view: a line that folds what is under it.
fn node(ui: &Ui, key: &str, label: &str, count: usize, open: bool, depth: u8) -> El {
    let toggle = key.to_string();
    row().w_full().h(ROW_H).pl(indent(depth)).pr(16.0).gap(8.0).center_y()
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
    let cells = row().w_full().h_full().gap(8.0).center_y().opacity(if struck { 0.42 } else { 1.0 })
        .child(el().w(STAR_W).child(text(if bookmarked { "★" } else { "" }).font(font(400.0, 11.0, 14.0)).color(ui.accent_amber)))
        .child(ruled)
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
    let mut line = row().w_full().h(ROW_H).pl(indent(depth)).pr(16.0).center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .fill(fill)
        .cursor(Cursor::Pointer).hover(theme::ink().alpha(0.03))
        .help(match e.rules.as_slice() {
            [] => format!("{} · {} · {}", summary(e, s.model.stopped()), e.client, e.start),
            rules => format!("{} · {} · {} · rules: {}", summary(e, s.model.stopped()), e.client, e.start, rules.join(", ")),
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
fn line(s: &WinState, ui: &Ui, r: &Row) -> El {
    match r {
        Row::Client { key, label, count, open } => node(ui, key, label, *count, *open, 0),
        Row::Host { key, host, count, open } => node(ui, key, host, *count, *open, 1),
        Row::Entry { seq, depth } => s.model.entry(*seq).map_or_else(el, |e| exchange(s, ui, e, *depth)),
    }
}
