//! The controls every part of the window is built from, each made once: buttons in their
//! three weights, tabs, the segmented switch, chips and tags, the surfaces of menus and
//! dialogs, the divider a pane is resized by, and the icons. A view says what a thing is
//! (a tab, a primary button, a status) and gets how it looks from here.

use rune::{Align, Color, Cursor, El, Icon, col, el, icon, row, text};

use crate::theme::{self, CONTROL_H, FIELD_H, R_L, R_M, R_S, R_XL, SetIn, Ui, ink};

// ── Icons ───────────────────────────────────────────────────────────────────────────────────
//
// Drawn here, on a 16 point grid with a 1.4 point line: nothing is loaded from anywhere.

macro_rules! line_icon {
    ($name:ident, $id:literal, $body:literal) => {
        pub static $name: Icon = Icon {
            name: concat!("geist-", $id),
            view: 16.0,
            body: concat!(r#"<g fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">"#, $body, "</g>"),
        };
    };
}

line_icon!(PAUSE, "pause", r#"<path d="M5.6 3.6v8.8M10.4 3.6v8.8" stroke-width="1.9"/>"#);
line_icon!(PLAY, "play", r#"<path d="M5.2 3.4l7.3 4.6-7.3 4.600z" fill="currentColor"/>"#);
line_icon!(CLEAR, "clear", r#"<circle cx="8" cy="8" r="5.4"/><path d="M4.2 11.8l7.600-7.600"/>"#);
line_icon!(MENU, "menu", r#"<path d="M2.8 4.500h10.400M2.8 8h10.400M2.8 11.500h10.400"/>"#);
line_icon!(CLOSE, "close", r#"<path d="M4.300 4.300l7.400 7.400M11.700 4.300l-7.400 7.400"/>"#);
line_icon!(PLUS, "plus", r#"<path d="M8 3.500v9M3.500 8h9"/>"#);
line_icon!(UP, "up", r#"<path d="M8 12.500v-9M4.500 7L8 3.500 11.500 7"/>"#);
line_icon!(DOWN, "down", r#"<path d="M8 3.500v9M4.500 9L8 12.500 11.500 9"/>"#);
line_icon!(CHEVRON_DOWN, "chevron-down", r#"<path d="M4.200 6.200L8 10l3.800-3.800"/>"#);
line_icon!(CHEVRON_RIGHT, "chevron-right", r#"<path d="M6.200 4.200L10 8l-3.800 3.800"/>"#);
line_icon!(COPY, "copy", r#"<rect x="5.800" y="5.800" width="7.400" height="7.400" rx="1.400"/><path d="M10.200 5.800V4.200a1.400 1.400 0 0 0-1.400-1.400H4.200a1.400 1.400 0 0 0-1.400 1.400v4.600a1.400 1.400 0 0 0 1.400 1.400h1.600"/>"#);
line_icon!(SEARCH, "search", r#"<circle cx="7" cy="7" r="4.200"/><path d="M10.200 10.200l3 3"/>"#);
line_icon!(FILTER, "filter", r#"<path d="M2.600 3.600h10.800L9.400 8.400v4l-2.800-1.200V8.400z"/>"#);
line_icon!(PANEL_RIGHT, "panel-right", r#"<rect x="2.200" y="3" width="11.600" height="10" rx="1.800"/><path d="M9.600 3v10"/>"#);
line_icon!(PANEL_BOTTOM, "panel-bottom", r#"<rect x="2.200" y="3" width="11.600" height="10" rx="1.800"/><path d="M2.200 8.800h11.600"/>"#);
line_icon!(MORE, "more", r#"<path d="M3.800 8h.01M8 8h.01M12.200 8h.01" stroke-width="2.200"/>"#);
line_icon!(STAR, "star", r#"<path d="M8 2.400l1.700 3.500 3.900.6-2.800 2.700.7 3.900L8 11.200l-3.500 1.900.7-3.900-2.800-2.700 3.900-.6z" fill="currentColor"/>"#);
line_icon!(TRAY, "tray", r#"<path d="M2.600 9.400l1.800-5.400h7.200l1.800 5.400v3.200H2.600z"/><path d="M2.600 9.400h3.100l.8 1.500h3l.8-1.500h3.100"/>"#);
line_icon!(ROWS, "rows", r#"<path d="M2.800 4.200h10.400M2.800 8h10.400M2.800 11.800h6.400"/>"#);
line_icon!(SEND, "send", r#"<path d="M13.400 2.600L2.600 7l4.300 1.700L8.600 13z"/><path d="M6.900 8.700l6.500-6.100"/>"#);
line_icon!(REPEAT, "repeat", r#"<path d="M3.200 7.200a4.900 4.900 0 0 1 8.600-2.400l1 1.100M12.900 3v3h-3M12.800 8.800a4.900 4.900 0 0 1-8.600 2.400l-1-1.100M3.100 13v-3h3"/>"#);
line_icon!(EDIT, "edit", r#"<path d="M3 13l.6-2.800 7-7 2.200 2.200-7 7zM9.400 4.400l2.200 2.200"/>"#);
line_icon!(TICK, "tick", r#"<path d="M3.500 8.400l3 3 6-6.600" stroke-width="1.800"/>"#);
line_icon!(WARN, "warn", r#"<path d="M8 2.800l5.600 9.800H2.400z"/><path d="M8 6.600v2.800M8 11.200h.01"/>"#);
line_icon!(COLUMNS, "columns", r#"<rect x="2.200" y="3" width="11.600" height="10" rx="1.800"/><path d="M6.200 3v10M9.800 3v10"/>"#);
line_icon!(GLOBE, "globe", r#"<circle cx="8" cy="8" r="5.6"/><path d="M2.400 8h11.200M8 2.400c-1.900 1.700-2.600 3.600-2.600 5.600S6.100 11.900 8 13.600M8 2.400c1.900 1.700 2.600 3.600 2.600 5.600S9.900 11.900 8 13.600"/>"#);
line_icon!(DEVICE, "device", r#"<rect x="4.400" y="1.900" width="7.200" height="12.200" rx="1.600"/><path d="M7.200 11.800h1.600"/>"#);

// ── Buttons ─────────────────────────────────────────────────────────────────────────────────

/// The one button of a pane that is not quiet: what the pane is there for (Send, Execute,
/// Save). `shortcut` is said beside its word, when it has one.
pub fn primary(ui: &Ui, label: &str, shortcut: &str) -> El {
    let mut b = row().h(30.0).px(14.0).gap(8.0).center().radius(R_M)
        .fill(ui.accent).hover(ink().alpha(0.10)).press(ui.shadow.alpha(0.14))
        .cursor(Cursor::Pointer).role("button").label(label).no_window_drag()
        .child(text(label).set_in(theme::label_strong()).color(ui.on_accent));
    if !shortcut.is_empty() {
        b = b.child(text(shortcut).set_beside(theme::small_strong(), theme::label_strong()).color(ui.on_accent.alpha(0.78)));
    }
    b
}

/// A button that ends or removes something (Abort, Delete): quiet until pointed at, and
/// never mistaken for the primary one.
pub fn danger(ui: &Ui, label: &str) -> El {
    el().h(30.0).px(14.0).center().radius(R_M)
        .fill(ui.accent_red.alpha(0.08)).border(1.0, ui.accent_red.alpha(0.55)).hover(ui.accent_red.alpha(0.14)).press(ui.shadow.alpha(0.14))
        .cursor(Cursor::Pointer).role("button").label(label).no_window_drag()
        .child(text(label).set_in(theme::label_strong()).color(ui.accent_red))
}

/// A square button that is an icon, and says what it does when pointed at.
pub fn icon_button(ui: &Ui, glyph: &'static Icon, tip: &str) -> El {
    el().size(24.0, 24.0).center().radius(R_S).hover(ink().alpha(0.08)).press(ink().alpha(0.04))
        .cursor(Cursor::Pointer).role("button").label(tip).help(tip).hover_group().no_window_drag()
        .child(icon(glyph, 14.0).color(ui.text_secondary).group_opacity(0.72, 1.0))
}

/// [`icon_button`] with a frame, for a bar where it stands among buttons with words.
pub fn tool_icon(ui: &Ui, glyph: &'static Icon, tip: &str, active: bool) -> El {
    el().size(CONTROL_H, CONTROL_H).center().radius(R_M)
        .fill(if active { ui.selected() } else { ui.bg_tertiary })
        .border(1.0, if active { ui.accent.alpha(0.55) } else { ui.border_subtle.alpha(0.7) })
        .hover(ink().alpha(0.06)).press(ink().alpha(0.03))
        .cursor(Cursor::Pointer).role("button").label(tip).help(tip).no_window_drag()
        .child(icon(glyph, 14.0).color(if active { ink() } else { ui.text_secondary }))
}

/// A quiet button with an icon before its word.
pub fn icon_text_button(ui: &Ui, glyph: &'static Icon, label: &str) -> El {
    row().h(CONTROL_H).pl(8.0).pr(10.0).gap(6.0).center().radius(R_M)
        .fill(ui.bg_tertiary).border(1.0, ui.border_subtle.alpha(0.7)).hover(ink().alpha(0.06)).press(ink().alpha(0.03))
        .cursor(Cursor::Pointer).role("button").label(label).no_window_drag()
        .child(icon(glyph, 13.0).color(ui.text_secondary))
        .child(text(label).set_in(theme::label()).color(ui.text_primary))
}

// ── Tabs and switches ───────────────────────────────────────────────────────────────────────

/// The row tabs stand in: put it at the foot of a pane's head, on its hairline.
pub fn tab_row() -> El {
    // In a pane too narrow for them all, they go on in a second row.
    row().w_full().min_h(30.0).gap(2.0).items_end().flex_wrap()
}

/// A tab: it chooses which of several pages a pane shows. The one that is open is
/// underlined in the accent; the others are quiet words.
pub fn tab(ui: &Ui, label: &str, active: bool) -> El {
    let mut t = el().h(30.0).px(10.0).center().corners([R_S, R_S, 0.0, 0.0])
        .hover(ink().alpha(0.05)).cursor(Cursor::Pointer).role("tab").label(label).no_window_drag()
        .child(text(label).set_in(theme::label()).color(if active { ink() } else { ui.text_muted }));
    if active {
        t = t.child(el().pin(Some(8.0), None, Some(8.0), Some(0.0)).h(2.0).radius(1.0).fill(ui.accent));
    }
    t
}

/// The track a segmented switch's choices stand in.
pub fn track(ui: &Ui) -> El {
    row().h(FIELD_H).padding(2.0).gap(2.0).center_y().radius(R_M).fill(ink().alpha(0.04)).border(1.0, ui.border)
}

/// One choice of a segmented switch: of a few things that exclude each other, the one that
/// holds (a view of the list, a viewer of a body, a kind of body).
pub fn segment(ui: &Ui, label: &str, active: bool) -> El {
    el().h(24.0).px(10.0).center().radius(R_S)
        .fill(if active { ui.chosen() } else { Color::TRANSPARENT })
        .hover(ink().alpha(0.06)).cursor(Cursor::Pointer).role("tab").label(label).no_window_drag()
        .child(text(label).set_in(theme::small_strong()).color(if active { ink() } else { ui.text_muted }))
}

/// A chip that stands alone: something offered to be taken (a profile, a connection).
pub fn chip(ui: &Ui, label: &str, active: bool) -> El {
    el().h(24.0).px(10.0).center().radius(12.0)
        .fill(if active { ui.chosen() } else { ink().alpha(0.04) })
        .border(1.0, if active { ui.accent.alpha(0.6) } else { ui.border_subtle.alpha(0.7) })
        .hover(ink().alpha(0.06)).cursor(Cursor::Pointer).role("tab").label(label)
        .child(text(label).set_in(theme::small_strong()).color(if active { ink() } else { ui.text_secondary }))
}

// ── Chips and tags that say how something stands ────────────────────────────────────────────

/// How something stands, in a bar: a light in `tone` and a word. `None` for a state that
/// is nothing to look at twice.
pub fn status_chip(ui: &Ui, tone: Option<Color>, label: &str) -> El {
    let (fill, edge, dot) = match tone {
        Some(tone) => (tone.alpha(0.10), tone.alpha(0.34), tone),
        None => (ink().alpha(0.035), ui.border_subtle.alpha(0.6), ui.text_faint),
    };
    row().h(24.0).pl(8.0).pr(10.0).gap(7.0).center_y().radius(12.0).fill(fill).border(1.0, edge).no_window_drag()
        .child(el().size(7.0, 7.0).radius(3.5).fill(dot))
        .child(text(label).set_in(theme::small_strong()).color(if tone.is_some() { ui.text_primary } else { ui.text_secondary }))
}

/// One fact of a summary line: `182 ms`, `h2`, `mirrored`. With a tone it is the fact that
/// says how it went.
pub fn fact(ui: &Ui, what: impl Into<String>, tone: Option<Color>) -> El {
    let (fill, ink) = match tone {
        Some(tone) => (tone.alpha(0.13), tone),
        None => (ink().alpha(0.05), ui.text_secondary),
    };
    el().h(20.0).px(7.0).center().radius(R_S).fill(fill)
        .child(text(what).set_in(if tone.is_some() { theme::small_strong() } else { theme::small() }).color(ink).selectable(true))
}

/// The ink a method is written in: what it does to the site, at a glance. Reading is
/// quiet; what changes something has a colour.
pub fn method_ink(ui: &Ui, method: &str) -> Color {
    match method {
        "GET" => ui.accent_green,
        "HEAD" | "OPTIONS" | "CONNECT" => ui.text_muted,
        "POST" => ui.accent_amber,
        "PUT" | "PATCH" => ui.accent_purple,
        "DELETE" => ui.accent_red,
        _ => ui.accent_light,
    }
}

/// A method as a tag of a list: the word in its colour, in the tag's type.
pub fn method_word(ui: &Ui, method: &str) -> El {
    text(method.to_string()).set_in(theme::caption()).color(method_ink(ui, method)).truncate()
}

/// A method as a tag with a ground, where it stands alone before a URL.
pub fn method_tag(ui: &Ui, method: &str) -> El {
    let tone = method_ink(ui, method);
    el().h(20.0).px(7.0).center().radius(R_S).fill(tone.alpha(0.13))
        .child(text(if method.is_empty() { "—".to_string() } else { method.to_string() }).set_in(theme::caption()).color(tone))
}

/// The colour of a status code, by its class. `None` for what is no code.
pub fn status_ink(ui: &Ui, status: u16) -> Color {
    match status {
        500.. => ui.accent_red,
        400.. => ui.accent_amber,
        300.. => ui.accent_purple,
        200.. => ui.accent_green,
        _ => ui.accent_light,
    }
}

/// A status as a tag of a list. A 2xx is a quiet word; what is no success has a ground,
/// so that a list of answers is scanned for the ones that went wrong.
pub fn status_tag(word: &str, tone: Color, loud: bool) -> El {
    el().h(18.0).px(5.0).center().radius(R_S).fill(if loud { tone.alpha(0.15) } else { Color::TRANSPARENT })
        .child(text(word.to_string()).set_in(theme::small_strong().mono()).color(tone))
}

// ── Fields and titles ───────────────────────────────────────────────────────────────────────

/// The box a field stands in.
pub fn field_box(ui: &Ui, inner: El) -> El {
    row().h(FIELD_H).px(9.0).center_y().radius(R_M).no_window_drag()
        .fill(ui.bg_primary).border(1.0, ui.border_subtle).hover_border(ui.accent.alpha(0.7))
        .child(inner)
}

/// The title of a section, in capitals.
pub fn section_title(ui: &Ui, t: &str) -> El {
    text(t.to_uppercase()).set_in(theme::caption()).color(ui.text_muted)
}

/// A box that is ticked or not.
pub fn checkbox(ui: &Ui, on: bool) -> El {
    let mut b = el().size(16.0, 16.0).center().radius(R_S)
        .fill(if on { ui.accent } else { Color::TRANSPARENT })
        .border(1.5, if on { ui.accent } else { ui.border_subtle })
        .cursor(Cursor::Pointer).role("checkbox").checked(on);
    if on {
        b = b.child(icon(&TICK, 12.0).color(ui.on_accent));
    }
    b
}

/// A key or a chord, as a cap.
pub fn key_cap(ui: &Ui, keys: &str) -> El {
    el().h(20.0).px(7.0).center().radius(R_S).fill(ui.bg_tertiary).border(1.0, ui.border_subtle.alpha(0.7))
        .child(text(keys).set_in(theme::small_strong()).color(ui.text_secondary))
}

/// A hairline across.
pub fn rule(ui: &Ui) -> El {
    el().w_full().h(1.0).fill(ui.border)
}

// ── States that fill a pane ─────────────────────────────────────────────────────────────────

/// The widest the words of an empty pane are set.
pub const EMPTY_W: f32 = 420.0;

/// What a pane shows when it has nothing to show: a mark, what is the case, and what to do
/// about it. `actions` are put under the words.
pub fn empty(ui: &Ui, glyph: &'static Icon, title: &str, says: impl Into<String>, actions: Option<El>) -> El {
    let says = says.into();
    // As wide as the pane leaves it, up to a measure that reads well: in a narrow pane the
    // words wrap to the pane, in the frame it narrows, and are never cut by its edge.
    let mut all = col().items_center().gap(10.0).w_full().max_w(EMPTY_W).min_w(0.0)
        .child(el().size(40.0, 40.0).center().radius(R_XL).fill(ink().alpha(0.04)).border(1.0, ui.border_subtle.alpha(0.6))
            .child(icon(glyph, 18.0).color(ui.text_muted)));
    if !title.is_empty() {
        all = all.child(text(title).set_in(theme::heading()).color(ui.text_primary).align(Align::Center));
    }
    if !says.is_empty() {
        all = all.child(text(says).set_in(theme::body()).color(ui.text_muted).wrap().align(Align::Center).selectable(true));
    }
    if let Some(actions) = actions {
        all = all.child(actions.mt(4.0));
    }
    el().w_full().grow(1.0).min_h(0.0).center().px(theme::S5).py(theme::S4).child(all)
}

/// A note that stands in a pane and wants to be seen: in `tone`, with what it says.
pub fn banner(tone: Color) -> El {
    row().w_full().px(10.0).py(7.0).gap(10.0).center_y().radius(R_M).fill(tone.alpha(0.09)).border(1.0, tone.alpha(0.38))
}

// ── Menus and dialogs ───────────────────────────────────────────────────────────────────────

/// The surface of a menu: what it stands on, its edge and its shadow. The caller anchors it
/// and says what closes it.
pub fn menu_surface(ui: &Ui, key: &str, width: f32) -> El {
    col().key(key.to_string()).w(width).padding(theme::S1).radius(R_L)
        .fill(ui.bg_elevated).border(1.0, ui.border_subtle).hit()
        .shadow(10.0, 28.0, ui.shadow.alpha(0.45))
        .transition(rune::Transition::none())
}

/// One line of a menu. `note` stands at its end: a shortcut, or how the thing stands. A
/// line that cannot be chosen now is faint and takes no press.
pub fn menu_item(ui: &Ui, label: &str, note: &str, enabled: bool) -> El {
    let mut item = row().w_full().h(28.0).px(10.0).gap(16.0).center_y().radius(R_S)
        .child(text(label).set_in(theme::label()).color(if enabled { ui.text_primary } else { ui.text_faint }).truncate().grow(1.0).min_w(0.0));
    if !note.is_empty() {
        item = item.child(text(note).set_beside(theme::small(), theme::label()).color(if enabled { ui.text_muted } else { ui.text_faint }).truncate().shrink().min_w(0.0));
    }
    if enabled { item.hover(ink().alpha(0.07)).cursor(Cursor::Pointer).role("menuitem").label(label) } else { item.disabled(true) }
}

/// A line of a menu that removes something.
pub fn menu_danger(ui: &Ui, label: &str) -> El {
    row().w_full().h(28.0).px(10.0).center_y().radius(R_S).hover(ui.accent_red.alpha(0.14)).cursor(Cursor::Pointer).role("menuitem").label(label)
        .child(text(label).set_in(theme::label()).color(ui.accent_red).truncate())
}

/// A line of a menu that is on or off: ticked when it is on. `note` stands at its end.
pub fn menu_check(ui: &Ui, label: &str, on: bool, note: &str) -> El {
    let tick = if on { icon(&TICK, 12.0).color(ui.accent) } else { el().size(12.0, 12.0) };
    let mut item = row().w_full().h(28.0).px(10.0).gap(8.0).center_y().radius(R_S)
        .hover(ink().alpha(0.07)).cursor(Cursor::Pointer).role("menuitemcheckbox").checked(on).label(label)
        .child(tick)
        .child(text(label).set_in(theme::label()).color(if on { ui.text_primary } else { ui.text_secondary }).truncate().grow(1.0).min_w(0.0));
    if !note.is_empty() {
        item = item.child(text(note).set_beside(theme::small(), theme::label()).color(ui.text_muted));
    }
    item
}

/// The hairline between two groups of a menu.
pub fn menu_rule(ui: &Ui) -> El {
    el().w_full().h(1.0).my(4.0).fill(ui.border_subtle.alpha(0.6))
}

/// The sheet of a dialog: its surface and what every dialog begins with, a title and what
/// it is about. The caller adds its content, says what closes it, and lays it over the
/// window with [`backdrop`].
pub fn sheet(ui: &Ui, key: &str, width: f32, title: &str, says: &str) -> El {
    let mut head = col().w_full().gap(6.0).child(text(title).set_in(theme::title()).color(ink()));
    if !says.is_empty() {
        head = head.child(text(says).set_in(theme::body()).color(ui.text_muted).wrap());
    }
    col().key(key.to_string()).w(width).padding(20.0).gap(16.0).radius(R_XL)
        .fill(ui.bg_secondary).border(1.0, ui.border_subtle).hit()
        .shadow(16.0, 48.0, ui.shadow.alpha(0.55))
        .role("dialog").label(title)
        .child(head)
}

/// A dialog over the dimmed window.
pub fn backdrop(ui: &Ui, key: &str, sheet: El) -> El {
    el().key(key.to_string()).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).center()
        .fill(ui.shadow.alpha(0.58)).no_window_drag()
        .child(sheet)
}

/// The buttons a dialog ends with, at its right.
pub fn sheet_foot() -> El {
    row().w_full().gap(8.0).center_y().justify_end().pt(4.0)
}

// ── The divider ─────────────────────────────────────────────────────────────────────────────

/// Which way a divider divides.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Axis {
    /// It stands between two columns and is dragged sideways.
    Columns,
    /// It lies between two rows and is dragged up and down.
    Rows,
}

/// How wide a divider is to the pointer. What is seen of it is a hairline in its middle.
pub const GRIP: f32 = 7.0;

/// The divider between two panes, to be laid over their boundary (it takes no room of its
/// own): a hairline that widens and takes the accent when pointed at, and keeps it while
/// it is `held`. The caller pins it and gives it its drag.
pub fn divider(ui: &Ui, axis: Axis, held: bool, label: &str) -> El {
    let line = if held { ui.accent } else { ui.border };
    let grip = el().center().hit()
        .fill(if held { ui.accent.alpha(0.32) } else { Color::TRANSPARENT }).hover_fill(ui.accent.alpha(0.32))
        .role("separator").label(label).focusable(false).no_window_drag()
        .transition(rune::Transition::none());
    match axis {
        Axis::Columns => grip.w(GRIP).cursor(Cursor::ResizeColumn).child(el().w(1.0).h_full().fill(line)),
        Axis::Rows => grip.h(GRIP).cursor(Cursor::ResizeRow).child(el().h(1.0).w_full().fill(line)),
    }
}
