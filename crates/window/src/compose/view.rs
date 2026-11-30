//! How the Compose tab is drawn: the saved requests and the history on the left, the
//! editor in the middle, the answer of the last sending on the right.
//!
//! Nothing here decides anything: every handler calls what `Compose`, `OpenDraft` and the
//! window's actions offer, and the view is drawn again from what they left.

use std::rc::Rc;

use rune::{Align, Color, Cursor, El, FileDialogOptions, FileDialogResult, Icon, Key, KeyEvent, Side, TextEdit, Tx, col, el, icon, row, text, text_input};

use super::draft::{Body, Draft, Field, Identity};
use super::{AnswerState, BodyKind, Compose, DirectAnswer, List, OpenDraft, Popup, RowEdit, Section, Slot, Target, now};
use crate::detail;
use crate::theme::{self, Ui, font, mono, scroll, tool_button};
use crate::window::{Tab, WinState, outcome_ink, size_label};

/// The methods the picker offers.
pub const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// The key of the URL field, for whoever gives it the focus.
pub const URL_KEY: &str = "compose-url";
const METHOD_KEY: &str = "compose-method";

/// The width of the left column.
const SIDE_W: f32 = 264.0;

static TICK: Icon = Icon {
    name: "geist-tick",
    view: 12.0,
    body: r#"<path d="M2.6 6.3l2.3 2.3 4.5-5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// The tabs of the answer pane: the body first, since that is what was asked for.
const ANSWER_TABS: [Tab; 5] = [Tab::Response, Tab::Request, Tab::Cookies, Tab::Timing, Tab::Overview];

/// Does `change` to the draft in front, and notes that the open drafts have changed.
fn with(s: &mut WinState, change: impl FnOnce(&mut OpenDraft)) {
    if let Some(open) = s.compose.current_mut() {
        change(open);
    }
    s.compose.touch();
}

/// After a keystroke in one of the draft's fields.
fn typed(s: &mut WinState, _: &mut Tx) {
    with(s, OpenDraft::absorb);
}

/// The ink a method is written in: what it does to the site, at a glance.
pub fn method_ink(ui: &Ui, method: &str) -> Color {
    match method {
        "GET" | "HEAD" => ui.accent_green,
        "POST" => ui.accent_amber,
        "PUT" | "PATCH" => ui.accent_blue,
        "DELETE" => ui.accent_red,
        _ => ui.accent_purple,
    }
}

pub(crate) fn small(ui: &Ui, t: impl Into<String>) -> El {
    text(t).font(font(400.0, 11.5, 16.0)).color(ui.text_muted)
}

pub(crate) fn title(ui: &Ui, t: &str) -> El {
    text(t.to_uppercase()).font(font(500.0, 10.0, 14.0)).color(ui.text_muted)
}

/// A text field of the draft in front. `plain` is prose (a name); everything else is data.
fn field(ui: &Ui, edit: &TextEdit, slot: Slot, hint: &str, plain: bool) -> El {
    text_input(edit, if plain { font(400.0, 12.5, 18.0) } else { mono(12.0) }).single_line()
        .cursor(Cursor::Text).color(theme::ink())
        .placeholder(hint, ui.text_muted.alpha(0.55)).label(hint)
        .grow(1.0).min_w(0.0).h(18.0)
        .on_edit(move |s: &mut WinState| s.compose.edit(slot))
        .on_input_change(typed)
}

/// The box a field stands in.
pub(crate) fn boxed(ui: &Ui, inner: El) -> El {
    row().h(28.0).px(9.0).center_y().radius(5.0).no_window_drag()
        .fill(ui.bg_primary).border(1.0, ui.border_subtle).hover_border(ui.accent_blue)
        .child(inner)
}

/// A small square button that says what it does when pointed at.
pub(crate) fn mini(ui: &Ui, glyph: &str, tip: &str) -> El {
    el().size(22.0, 22.0).center().radius(4.0).hover(theme::ink().alpha(0.08))
        .cursor(Cursor::Pointer).role("button").label(tip).help(tip)
        .child(text(glyph).font(font(500.0, 12.0, 14.0)).color(ui.text_muted))
}

/// One choice of a switch.
pub(crate) fn chip(ui: &Ui, label: &str, active: bool) -> El {
    el().h(24.0).px(10.0).center().radius(5.0)
        .fill(if active { ui.accent_blue.alpha(0.22) } else { Color::TRANSPARENT })
        .border(1.0, if active { ui.accent_blue } else { ui.border })
        .hover(theme::ink().alpha(0.05))
        .cursor(Cursor::Pointer).role("tab").label(label)
        .child(text(label).font(font(500.0, 11.5, 14.0)).color(if active { theme::ink() } else { ui.text_muted }))
}

/// The one button of the tab that is not quiet.
pub(crate) fn primary(ui: &Ui, label: &str, shortcut: &str) -> El {
    row().h(30.0).px(14.0).gap(8.0).center().radius(5.0)
        .fill(ui.accent_blue).hover(theme::ink().alpha(0.10)).press(Color::BLACK.alpha(0.14))
        .cursor(Cursor::Pointer).role("button").label(label).no_window_drag()
        .child(text(label).font(font(600.0, 12.5, 16.0)).color(Color::WHITE))
        .child(text(shortcut).font(font(500.0, 11.0, 14.0)).color(Color::WHITE.alpha(0.75)))
}

fn check(ui: &Ui, on: bool) -> El {
    let mut b = el().size(16.0, 16.0).center().radius(4.0)
        .fill(if on { ui.accent_blue } else { Color::TRANSPARENT })
        .border(1.5, if on { ui.accent_blue } else { ui.border_subtle })
        .cursor(Cursor::Pointer).role("checkbox").checked(on).label("Send this line").help(if on { "Sent. Press to leave it out" } else { "Left out. Press to send it" });
    if on {
        b = b.child(icon(&TICK, 12.0).color(Color::WHITE));
    }
    b
}

// ── The left column ─────────────────────────────────────────────────────────────────────────

/// How long ago `at` was, in a word or two.
pub fn ago(at: u64, now: u64) -> String {
    match now.saturating_sub(at) {
        s if s < 60 => "now".to_string(),
        s if s < 3600 => format!("{} min", s / 60),
        s if s < 86_400 => format!("{} h", s / 3600),
        s => format!("{} d", s / 86_400),
    }
}

fn method_tag(ui: &Ui, method: &str) -> El {
    // Long methods are cut to what tells them apart.
    let short: String = match method {
        "DELETE" => "DEL".into(),
        "OPTIONS" => "OPT".into(),
        "PATCH" => "PTCH".into(),
        other => other.chars().take(4).collect(),
    };
    el().w(34.0).child(text(short).font(font(600.0, 10.0, 14.0)).color(method_ink(ui, method)))
}

/// A line of the left column.
fn side_line(ui: &Ui, active: bool) -> El {
    row().w_full().h(28.0).pl(14.0).pr(6.0).gap(6.0).center_y()
        .fill(if active { ui.accent_blue.alpha(0.18) } else { Color::TRANSPARENT })
        .hover(theme::ink().alpha(0.04)).cursor(Cursor::Pointer)
}

fn rename_field(ui: &Ui, edit: &TextEdit) -> El {
    boxed(ui, text_input(edit, font(400.0, 12.5, 18.0)).single_line().key("compose-rename")
        .cursor(Cursor::Text).color(theme::ink()).label("Name").grow(1.0).min_w(0.0).h(18.0).autofocus()
        .on_edit(|s: &mut WinState| s.compose.edit(Slot::Rename))
        .on_submit(|s: &mut WinState, _: &mut Tx| s.compose.finish_rename())
        .on_input_key(|s: &mut WinState, event: &KeyEvent, _: &mut Tx| {
            if event.key == Key::Escape {
                s.compose.renaming = None;
                return true;
            }
            false
        }))
        .h(24.0).grow(1.0).min_w(0.0)
}

/// The key of a saved request's line: its menu opens under it.
fn saved_key(id: u64) -> String {
    format!("compose-saved-{id}")
}

fn sidebar(s: &WinState, ui: &Rc<Ui>) -> El {
    let c = &s.compose;
    let wanted = c.search.text.trim().to_ascii_lowercase();
    let matches = |d: &Draft| wanted.is_empty() || d.title().to_ascii_lowercase().contains(&wanted) || d.url.to_ascii_lowercase().contains(&wanted) || d.method.to_ascii_lowercase() == wanted;
    let open_id = c.current().map(|open| open.draft.id);

    let search = row().w_full().h(44.0).px(10.0).center_y().border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .child(boxed(ui, text_input(&c.search, font(400.0, 12.5, 18.0)).single_line().key("compose-search")
            .cursor(Cursor::Text).color(theme::ink()).placeholder("Search saved and sent", ui.text_muted.alpha(0.55)).label("Search")
            .grow(1.0).min_w(0.0).h(18.0)
            .on_edit(|s: &mut WinState| s.compose.edit(Slot::Search))).w_full());

    let mut list = col().w_full().pb(10.0);
    list = list.child(row().w_full().h(30.0).pl(14.0).pr(8.0).center_y().mt(4.0)
        .child(title(ui, "Saved").grow(1.0))
        .child(mini(ui, "+", "New folder").key("compose-add-folder").on_press(|s: &mut WinState| s.compose.add_folder())));
    if c.saved.folders.is_empty() {
        list = list.child(small(ui, "Nothing saved yet. Save a request (⌘S) to keep it here.").wrap().px(14.0).pb(6.0));
    }
    for (at, folder) in c.saved.folders.iter().enumerate() {
        let folded = c.folded.contains(&at);
        let target = Target::Folder(at);
        let mut head = side_line(ui, false).key(format!("compose-folder-{at}"))
            .on_press(move |s: &mut WinState| {
                let folded = &mut s.compose.folded;
                match folded.iter().position(|have| *have == at) {
                    Some(found) => {
                        folded.remove(found);
                    }
                    None => folded.push(at),
                }
            })
            .on_secondary_press(move |s: &mut WinState, point, _: &mut Tx| s.compose.popup = Some(Popup::Item(target, Some(point))))
            .child(el().w(10.0).child(text(if folded { "▸" } else { "▾" }).font(font(400.0, 10.0, 14.0)).color(ui.text_muted)));
        head = match &c.renaming {
            Some((renamed, edit)) if *renamed == target => head.child(rename_field(ui, edit)),
            _ => head
                .child(text(folder.name.clone()).font(font(600.0, 12.0, 16.0)).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
                .child(small(ui, folder.drafts.len().to_string()).pr(6.0)),
        };
        list = list.child(head);
        if folded {
            continue;
        }
        for draft in folder.drafts.iter().filter(|d| matches(d)) {
            let id = draft.id;
            let target = Target::Saved(id);
            let mut line = side_line(ui, open_id == Some(id)).pl(30.0).key(saved_key(id))
                .help(draft.url.clone())
                .on_press(move |s: &mut WinState| s.compose.open_saved(id))
                .on_secondary_press(move |s: &mut WinState, point, _: &mut Tx| s.compose.popup = Some(Popup::Item(target, Some(point))))
                .child(method_tag(ui, &draft.method));
            line = match &c.renaming {
                Some((renamed, edit)) if *renamed == target => line.child(rename_field(ui, edit)),
                _ => line.child(text(draft.title()).font(font(400.0, 12.5, 16.0)).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
                    .child(mini(ui, "⋯", "Rename, duplicate, move, delete").on_press(move |s: &mut WinState| s.compose.popup = Some(Popup::Item(target, None)))),
            };
            list = list.child(line);
        }
    }

    list = list.child(row().w_full().h(30.0).pl(14.0).pr(8.0).center_y().mt(10.0).border_sides([1.0, 0.0, 0.0, 0.0], ui.border)
        .child(title(ui, "History").grow(1.0))
        .child(small(ui, if c.history.sent.is_empty() { String::new() } else { c.history.sent.len().to_string() }).pr(6.0)));
    if c.history.sent.is_empty() {
        list = list.child(small(ui, "What you send is listed here, the newest first.").wrap().px(14.0));
    }
    let moment = now();
    for (at, sent) in c.history.sent.iter().enumerate().filter(|(_, sent)| matches(&sent.draft)) {
        let (status, ink) = match sent.status {
            None => ("…".to_string(), ui.text_muted),
            Some(0) => ("ERR".to_string(), ui.accent_red),
            Some(status) => (status.to_string(), if status >= 500 { ui.accent_red } else if status >= 400 { ui.accent_amber } else if status >= 300 { ui.accent_blue } else { ui.accent_green }),
        };
        list = list.child(side_line(ui, false).key(format!("compose-sent-{at}-{}", sent.seq))
            .help(format!("{} {} · exchange {} · press to open it as a new draft", sent.draft.method, sent.draft.url, sent.seq))
            .on_press(move |s: &mut WinState| s.compose.open_sent(at))
            .child(method_tag(ui, &sent.draft.method))
            .child(text(super::draft::short_url(&sent.draft.url)).font(mono(11.5)).color(ui.text_primary).truncate().grow(1.0).min_w(0.0))
            .child(el().w(28.0).child(text(status).font(font(600.0, 11.0, 14.0)).color(ink)))
            .child(row().w(40.0).justify_end().pr(6.0).child(small(ui, ago(sent.at, moment)))));
    }

    let foot = row().w_full().h(46.0).px(10.0).gap(8.0).center_y().border_sides([1.0, 0.0, 0.0, 0.0], ui.border)
        .child(tool_button(ui, "New request", false).key("compose-new").help("A new, empty request (⌘T)").grow(1.0)
            .on_press_tx(|s: &mut WinState, tx: &mut Tx| {
                s.compose.new_draft();
                tx.focus(URL_KEY, false);
            }))
        .child(tool_button(ui, "Paste cURL", false).key("compose-paste-curl").help("Make a request from the cURL command on the clipboard").grow(1.0)
            .on_press_tx(paste_curl));
    col().w(SIDE_W).h_full().fill(ui.bg_secondary)
        .child(search)
        .child(el().w_full().grow(1.0).min_h(0.0).child(scroll(ui, col().key("compose-side-scroll").pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).child(list))))
        .child(foot)
}

/// "Paste cURL": the clipboard is read, and what it holds is made a draft or said not to
/// be a command.
fn paste_curl(_: &mut WinState, tx: &mut Tx) {
    tx.read_clipboard(|s: &mut WinState, content: &rune::ClipboardContent, _: &mut Tx| {
        if let Err(why) = s.compose.paste_curl(content.text()) {
            s.compose.notice = format!("The clipboard holds no cURL command that could be read: {why}");
        }
    });
}

// ── The editor ──────────────────────────────────────────────────────────────────────────────

/// The open drafts, as tabs.
fn draft_tabs(s: &WinState, ui: &Ui) -> El {
    let mut tabs = row().w_full().h(36.0).pl(8.0).pr(8.0).gap(2.0).items_end().fill(ui.bg_secondary).border_sides([0.0, 0.0, 1.0, 0.0], ui.border);
    for (at, open) in s.compose.open.iter().enumerate() {
        let active = at == s.compose.active;
        let name = open.draft.title();
        let shown = match super::draft::short_url(&open.draft.url) {
            _ if !open.draft.name.trim().is_empty() => open.draft.name.clone(),
            url if url.is_empty() => "New request".to_string(),
            url => url,
        };
        tabs = tabs.child(row().key(format!("compose-tab-{}", open.draft.id)).h(30.0).max_w(200.0).min_w(64.0).shrink().pl(10.0).pr(4.0).gap(6.0).center_y()
            .corners([6.0, 6.0, 0.0, 0.0])
            .fill(if active { ui.bg_primary } else { Color::TRANSPARENT })
            .border_sides(if active { [1.0, 1.0, 0.0, 1.0] } else { [0.0; 4] }, ui.border)
            .hover(theme::ink().alpha(0.04)).cursor(Cursor::Pointer).role("tab").label(name.clone()).help(name)
            .on_press(move |s: &mut WinState| {
                s.compose.active = at;
                s.compose.paste_offer = None;
                s.compose.touch();
            })
            .on_middle_press(move |s: &mut WinState, _: &mut Tx| s.compose.close(at))
            .child(text(open.draft.method.clone()).font(font(600.0, 10.0, 14.0)).color(method_ink(ui, &open.draft.method)))
            .child(text(shown).font(font(if active { 500.0 } else { 400.0 }, 12.0, 16.0)).color(if active { theme::ink() } else { ui.text_muted }).truncate().grow(1.0).min_w(0.0))
            // A dot for what the saved requests do not have yet.
            .child(el().size(6.0, 6.0).radius(3.0).fill(if open.unsaved() { ui.accent_amber } else { Color::TRANSPARENT }))
            .child(mini(ui, "×", "Close (⌘W)").size(18.0, 18.0).on_press(move |s: &mut WinState| s.compose.close(at))));
    }
    tabs.child(mini(ui, "+", "New request (⌘T)").mb(4.0).ml(2.0).on_press_tx(|s: &mut WinState, tx: &mut Tx| {
        s.compose.new_draft();
        tx.focus(URL_KEY, false);
    }))
}

/// What the middle says when no draft is open.
fn nothing_open(ui: &Ui) -> El {
    let way = |keys: &str, what: &str| {
        row().gap(12.0).center_y()
            .child(row().w(92.0).justify_end().child(el().h(20.0).px(7.0).center().radius(4.0).fill(ui.bg_tertiary).border(1.0, ui.border)
                .child(text(keys).font(font(500.0, 10.5, 14.0)).color(ui.text_muted))))
            .child(text(what).font(font(400.0, 12.5, 18.0)).color(ui.text_muted))
    };
    col().w_full().grow(1.0).min_h(0.0).center().gap(22.0)
        .child(col().items_center().gap(6.0)
            .child(text("No request open").font(font(600.0, 16.0, 22.0)).color(ui.text_primary))
            .child(text("Build a request and the proxy sends it, as the client you choose. What comes back is recorded like everything else.")
                .font(font(400.0, 12.5, 19.0)).color(ui.text_muted).wrap().align(Align::Center).max_w(430.0)))
        .child(row().gap(10.0)
            .child(primary(ui, "New request", "⌘T").on_press_tx(|s: &mut WinState, tx: &mut Tx| {
                s.compose.new_draft();
                tx.focus(URL_KEY, false);
            }))
            .child(tool_button(ui, "Paste cURL", false).h(30.0).on_press_tx(paste_curl)))
        .child(col().gap(8.0)
            .child(way("⌘E", "in Traffic: edit the selected exchange here"))
            .child(way("⌘R", "in Traffic: send the selected exchange again, as recorded"))
            .child(way("⌘↵", "send the request"))
            .child(way("⌘S", "save it to the list on the left"))
            .child(way("⇧⌘T", "bring back the draft that was closed last")))
}

/// The line with the method, the URL and Send.
fn url_line(s: &WinState, ui: &Ui, open: &OpenDraft, layer: &mut Vec<El>) -> El {
    let sending = matches!(open.answer.as_ref().map(|a| &a.state), Some(AnswerState::Sending));
    let method = open.draft.method.clone();
    let picking = matches!(s.compose.popup, Some(Popup::Method));
    let picker = row().key(METHOD_KEY).h(32.0).w(104.0).pl(12.0).pr(8.0).center_y().corners([5.0, 0.0, 0.0, 5.0])
        .fill(ui.bg_tertiary).border(1.0, ui.border_subtle).hover(theme::ink().alpha(0.05))
        .cursor(Cursor::Pointer).role("combobox").label("Method").no_window_drag()
        .on_press(move |s: &mut WinState| s.compose.popup = if picking { None } else { Some(Popup::Method) })
        .child(text(if method.is_empty() { "METHOD".to_string() } else { method.clone() }).font(font(600.0, 12.0, 16.0)).color(method_ink(ui, &method)).truncate().grow(1.0).min_w(0.0))
        .child(text("▾").font(font(400.0, 10.0, 14.0)).color(ui.text_muted));
    if picking {
        layer.push(method_list(ui, open));
    }
    let url = row().h(32.0).grow(1.0).min_w(0.0).px(10.0).center_y().ml(-1.0).corners([0.0, 5.0, 5.0, 0.0])
        .fill(ui.bg_primary).border(1.0, ui.border_subtle).hover_border(ui.accent_blue)
        .child(field(ui, &open.edits.url, Slot::Url, "https://example.com/path?name=value", false).key(URL_KEY)
            .on_submit(|s: &mut WinState, _: &mut Tx| s.send_draft())
            // A cURL command pasted into the empty field is offered as what it is.
            .on_input_paste(|s: &mut WinState, content: &rune::ClipboardContent, _: &mut Tx| s.compose.offer_curl(content.text())));
    let send = primary(ui, if sending { "Sending…" } else { "Send" }, "⌘↵").key("compose-send").opacity(if sending { 0.6 } else { 1.0 })
        .help("Send the request through the proxy").on_press(|s: &mut WinState| s.send_draft()).h(32.0);
    row().w_full().gap(8.0).center_y().child(row().grow(1.0).min_w(0.0).child(picker).child(url)).child(send)
}

fn method_list(ui: &Ui, open: &OpenDraft) -> El {
    let mut list = col().key("compose-method-list").w(150.0).padding(5.0).radius(6.0)
        .fill(ui.bg_elevated).border(1.0, ui.border_subtle).hit()
        .shadow(8.0, 24.0, Color::BLACK.alpha(0.35))
        .anchored(METHOD_KEY, Side::Bottom, Align::Start, 4.0)
        .role("listbox").label("Method").transition(rune::Transition::none())
        .modal(true, |s: &mut WinState| s.compose.popup = None);
    for method in METHODS {
        list = list.child(row().w_full().h(28.0).px(10.0).center_y().radius(4.0)
            .fill(if open.draft.method == method { theme::ink().alpha(0.06) } else { Color::TRANSPARENT })
            .hover(theme::ink().alpha(0.06)).cursor(Cursor::Pointer).role("option").label(method)
            .on_press(move |s: &mut WinState| {
                with(s, |open| open.draft.method = method.to_string());
                s.compose.popup = None;
            })
            .child(text(method).font(font(600.0, 12.0, 16.0)).color(method_ink(ui, method))));
    }
    // Any other word is a method too.
    list.child(el().w_full().h(1.0).my(4.0).fill(ui.border))
        .child(boxed(ui, text_input(&open.edits.method, font(500.0, 12.0, 16.0)).single_line().key("compose-method-own")
            .cursor(Cursor::Text).color(theme::ink()).placeholder("Another, then ↵", ui.text_muted.alpha(0.55)).label("Another method")
            .grow(1.0).min_w(0.0).h(18.0)
            .on_edit(|s: &mut WinState| s.compose.edit(Slot::Method))
            .on_submit(|s: &mut WinState, _: &mut Tx| {
                with(s, |open| {
                    let typed = open.edits.method.text.trim().to_ascii_uppercase();
                    if !typed.is_empty() {
                        open.draft.method = typed;
                    }
                    open.edits.method.replace_text("");
                });
                s.compose.popup = None;
            })).w_full())
}

/// The offer made when a cURL command was pasted into the empty URL field.
fn paste_offer(ui: &Ui, command: &str) -> El {
    let first: String = command.split_whitespace().take(4).collect::<Vec<_>>().join(" ");
    row().w_full().px(10.0).py(7.0).gap(10.0).center_y().radius(5.0).fill(ui.accent_blue.alpha(0.12)).border(1.0, ui.accent_blue.alpha(0.5))
        .child(col().grow(1.0).min_w(0.0)
            .child(text("The clipboard holds a cURL command.").font(font(500.0, 12.0, 16.0)).color(ui.text_primary))
            .child(text(format!("{first} …")).font(mono(11.0)).color(ui.text_muted).truncate()))
        .child(tool_button(ui, "Paste as cURL", true).key("compose-offer-curl").on_press(|s: &mut WinState| {
            if let Some(command) = s.compose.paste_offer.take()
                && let Err(why) = s.compose.paste_curl(&command)
            {
                s.compose.notice = format!("The command could not be read: {why}");
            }
        }))
        .child(tool_button(ui, "Paste as text", false).on_press(|s: &mut WinState| {
            if let Some(command) = s.compose.paste_offer.take() {
                with(s, |open| {
                    open.edits.url.replace_text(command.trim());
                    open.absorb();
                });
            }
        }))
        .child(mini(ui, "×", "Neither").on_press(|s: &mut WinState| s.compose.paste_offer = None))
}

/// How the rows of a list find their fields again in the window's state, and what their
/// buttons do: the same rows are a draft's parameters, headers and form fields here, and
/// the header lines of an exchange held at a breakpoint.
#[derive(Clone, Copy)]
pub struct Rows {
    /// What the keys of the rows begin with.
    pub key: &'static str,
    /// The field of row `at`: its name (`false`) or its value (`true`).
    pub edit: fn(&mut WinState, usize, bool) -> &mut TextEdit,
    /// After a keystroke in any of them.
    pub typed: fn(&mut WinState, &mut Tx),
    pub toggle: fn(&mut WinState, usize),
    /// One place up (`-1`) or down (`1`).
    pub shift: fn(&mut WinState, usize, isize),
    pub remove: fn(&mut WinState, usize),
    pub add: fn(&mut WinState),
}

/// The rows of one list of the draft in front.
macro_rules! draft_rows {
    ($list:expr, $key:literal) => {
        Rows {
            key: $key,
            edit: |s, at, value| s.compose.edit(Slot::Row($list, at, value)),
            typed,
            toggle: |s, at| with(s, |open| open.toggle_row($list, at)),
            shift: |s, at, by| with(s, |open| open.move_row($list, at, by)),
            remove: |s, at| with(s, |open| open.remove_row($list, at)),
            add: |s| with(s, |open| open.add_row($list)),
        }
    };
}

const PARAMS: Rows = draft_rows!(List::Params, "compose-Params");
const HEADERS: Rows = draft_rows!(List::Headers, "compose-Headers");
const FORM: Rows = draft_rows!(List::Form, "compose-Form");

/// A list of fields as rows: a checkbox, the name, the value, and the buttons that move
/// and remove a row. The order shown is the order sent.
pub fn rows(ui: &Ui, lens: Rows, fields: &[Field], edits: &[RowEdit], hints: (&str, &str), add: &str) -> El {
    let Rows { key, edit, typed, toggle, shift, remove, add: add_row } = lens;
    let input = |edit_of: &TextEdit, hint: &str, at: usize, value: bool| {
        text_input(edit_of, mono(12.0)).single_line()
            .cursor(Cursor::Text).color(theme::ink())
            .placeholder(hint, ui.text_muted.alpha(0.55)).label(hint)
            .grow(1.0).min_w(0.0).h(18.0)
            .on_edit(move |s: &mut WinState| edit(s, at, value))
            .on_input_change(typed)
            .key(format!("{key}-{at}-{}", if value { "value" } else { "name" }))
    };
    let mut all = col().w_full();
    if !fields.is_empty() {
        all = all.child(row().w_full().h(24.0).gap(8.0).center_y()
            .child(el().w(16.0))
            .child(el().w_frac(0.32).child(title(ui, "Name")))
            .child(el().grow(1.0).child(title(ui, "Value")))
            .child(el().w(70.0)));
    }
    for (at, (f, row_edit)) in fields.iter().zip(edits).enumerate() {
        let cell = |inner: El| row().h(26.0).px(8.0).center_y().radius(4.0).fill(ui.bg_primary).border(1.0, ui.border).hover_border(ui.accent_blue).opacity(if f.on { 1.0 } else { 0.45 }).child(inner);
        let last = at + 1 == fields.len();
        all = all.child(row().key(format!("{key}-{at}")).w_full().h(32.0).gap(8.0).center_y()
            .child(check(ui, f.on).on_press(move |s: &mut WinState| toggle(s, at)))
            .child(cell(input(&row_edit.name, hints.0, at, false)).w_frac(0.32))
            .child(cell(input(&row_edit.value, hints.1, at, true)).grow(1.0).min_w(0.0))
            .child(row().w(70.0).gap(2.0)
                .child(mini(ui, "↑", "Move up: it is sent earlier").opacity(if at == 0 { 0.3 } else { 1.0 }).on_press(move |s: &mut WinState| shift(s, at, -1)))
                .child(mini(ui, "↓", "Move down: it is sent later").opacity(if last { 0.3 } else { 1.0 }).on_press(move |s: &mut WinState| shift(s, at, 1)))
                .child(mini(ui, "×", "Remove").on_press(move |s: &mut WinState| remove(s, at)))));
    }
    all.child(row().w_full().pt(6.0).pl(if fields.is_empty() { 0.0 } else { 24.0 })
        .child(tool_button(ui, add, false).key(format!("{key}-add")).on_press(move |s: &mut WinState| add_row(s))))
}

/// The box a long text is edited in: it fills what it is given and scrolls. `input` is
/// the text field, with its handlers.
pub fn text_box(ui: &Ui, key: &str, input: El) -> El {
    el().w_full().grow(1.0).min_h(120.0).radius(5.0).fill(ui.bg_primary).border(1.0, ui.border_subtle)
        .child(scroll(ui, col().key(key.to_string()).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).padding(10.0).child(input)))
}

fn params(ui: &Ui, open: &OpenDraft) -> El {
    let mut all = col().w_full().gap(10.0);
    if open.draft.params.is_empty() {
        all = all.child(small(ui, "The URL has no query. A parameter added here is written into the URL, and one typed into the URL appears here.").wrap());
    }
    all = all.child(rows(ui, PARAMS, &open.draft.params, &open.edits.params, ("name", "value"), "Add parameter"));
    if !open.draft.params.is_empty() {
        all = all.child(small(ui, "Shown as they stand in the URL: nothing is decoded, so nothing can come back different.").wrap().pt(4.0));
    }
    all
}

/// "Use Chrome's cookies", and beside it what it does or why it cannot just now.
fn chrome_cookies(s: &WinState, ui: &Ui) -> El {
    let unavailable = s.chrome_unavailable();
    let mut button = tool_button(ui, "Use Chrome's cookies", false).key("compose-chrome-cookies")
        .help("Ask the Chrome extension which cookies Chrome would send to this URL, and put them into the Cookie line");
    button = match unavailable {
        Some(_) => button.disabled(true).opacity(0.5),
        None => button.on_press(|s: &mut WinState| s.use_chrome_cookies()),
    };
    let said = unavailable.unwrap_or_else(|| "Fills the Cookie line with what Chrome holds for this URL, HttpOnly ones included. They stay in this draft; a saved request keeps them only if you save it with them.".into());
    row().w_full().gap(10.0).center_y().child(button).child(small(ui, said).wrap().grow(1.0).min_w(0.0))
}

fn headers(s: &WinState, ui: &Ui, open: &OpenDraft) -> El {
    let mut all = col().w_full().gap(10.0)
        .child(rows(ui, HEADERS, &open.draft.headers, &open.edits.headers, ("Header-Name", "value"), "Add header"))
        .child(chrome_cookies(s, ui));
    if open.draft.identity == Identity::Chrome {
        all = all.child(small(ui, "Sent through Chrome: the order and spelling of these lines are Chrome's, and some are not sent as written. Identity lists them.").color(ui.accent_amber).wrap());
        return all;
    }
    let note = match (open.draft.header("content-length"), open.draft.content_length_typed) {
        (Some(_), false) => Some("Content-Length follows the body when the request is sent."),
        (Some(_), true) => Some("Content-Length is sent as you typed it. The proxy refuses the request when it is not the body's length."),
        (None, _) => None,
    };
    if let Some(note) = note {
        all = all.child(small(ui, note).wrap());
    }
    all.child(small(ui, "Sent in this order and spelling. Nothing is added but what the connection cannot do without; the Overview of the answer says what that was.").wrap())
}

/// The body's editor: a box that fills the section and scrolls.
fn body_text(ui: &Ui, open: &OpenDraft) -> El {
    let hint = if open.json { "{\n  \"name\": \"value\"\n}" } else { "The body, as it is to be sent" };
    let input = text_input(&open.edits.body, mono(12.0)).key("compose-body").w_full().cursor(Cursor::Text)
        .color(theme::ink()).placeholder(hint, ui.text_muted.alpha(0.55)).label("Body")
        .on_edit(|s: &mut WinState| s.compose.edit(Slot::Body))
        .on_input_change(typed);
    text_box(ui, "compose-body-scroll", input)
}

fn body(ui: &Ui, open: &OpenDraft) -> El {
    let kind = open.body_kind();
    let mut switch = row().w_full().gap(4.0).center_y();
    let offered: &[BodyKind] = if kind == BodyKind::Binary {
        &[BodyKind::None, BodyKind::Text, BodyKind::Json, BodyKind::Form, BodyKind::File, BodyKind::Binary]
    } else {
        &[BodyKind::None, BodyKind::Text, BodyKind::Json, BodyKind::Form, BodyKind::File]
    };
    for &choice in offered {
        switch = switch.child(chip(ui, choice.title(), choice == kind).on_press(move |s: &mut WinState| with(s, |open| open.set_body_kind(choice))));
    }
    switch = switch.child(el().grow(1.0));
    let size = match &open.draft.body {
        Body::None => None,
        Body::File(path) => std::fs::metadata(path).ok().map(|meta| meta.len()),
        Body::Text(text) => Some(text.len() as u64),
        Body::Bytes(bytes) => Some(bytes.len() as u64),
        Body::Form(fields) => Some(super::draft::form_encode(fields).len() as u64),
    };
    if let Some(size) = size {
        switch = switch.child(small(ui, size_label(size)).pr(6.0));
    }
    if kind == BodyKind::Json {
        switch = switch.child(tool_button(ui, "Format JSON", false).key("compose-format").help("Indent the body; it is sent as it then stands")
            .on_press(|s: &mut WinState| {
                let mut said = String::new();
                with(s, |open| said = open.format_json().err().unwrap_or_default());
                s.compose.notice = said;
            }));
    }
    let middle = |what: &str| el().w_full().grow(1.0).min_h(0.0).center().px(30.0).child(text(what).font(font(400.0, 12.5, 19.0)).color(ui.text_muted).w_full().wrap().align(Align::Center));
    let content = match &open.draft.body {
        Body::None => middle("This request has no body."),
        Body::Text(_) => body_text(ui, open),
        Body::Form(fields) => col().w_full().grow(1.0).min_h(0.0).gap(8.0)
            .child(rows(ui, FORM, fields, &open.edits.form, ("name", "value"), "Add field"))
            .child(small(ui, "Sent as name=value&…, percent-encoded.").wrap()),
        Body::File(path) => {
            let state = match std::fs::metadata(path) {
                _ if path.as_os_str().is_empty() => small(ui, "No file is chosen."),
                Ok(meta) if meta.is_file() => small(ui, format!("{}; read when the request is sent.", size_label(meta.len()))),
                Ok(_) => small(ui, "That is not a file.").color(ui.accent_red),
                Err(e) => small(ui, format!("It cannot be read: {e}")).color(ui.accent_red),
            };
            col().w_full().grow(1.0).min_h(0.0).gap(8.0)
                .child(row().w_full().gap(8.0).center_y()
                    .child(boxed(ui, field(ui, &open.edits.file, Slot::File, "/path/to/the/body", false).key("compose-file")).grow(1.0).min_w(0.0))
                    .child(tool_button(ui, "Choose…", false).h(28.0).on_press_tx(|_: &mut WinState, tx: &mut Tx| {
                        let options = FileDialogOptions { title: "The file to send as the body".into(), ..FileDialogOptions::default() };
                        tx.open_file(options, |s: &mut WinState, picked: FileDialogResult, _: &mut Tx| match picked {
                            Ok(Some(path)) => with(s, |open| {
                                open.draft.body = Body::File(path);
                                open.refresh();
                            }),
                            Ok(None) => {}
                            Err(e) => s.compose.notice = format!("the file dialog could not be shown: {e}"),
                        });
                    })))
                .child(state)
        }
        Body::Bytes(bytes) => middle(&format!("A body of {} that is not text, as it was recorded. It is sent untouched; choose another kind to replace it.", size_label(bytes.len() as u64))),
    };
    col().w_full().h_full().gap(10.0).child(switch).child(content)
}

/// One way of being someone: a round mark, what it is called, what it means.
fn way(ui: &Ui, on: bool, name: &str, means: String, extra: Option<El>) -> El {
    let mark = el().size(16.0, 16.0).center().radius(8.0).border(1.5, if on { ui.accent_blue } else { ui.border_subtle }).mt(1.0)
        .child(el().size(8.0, 8.0).radius(4.0).fill(if on { ui.accent_blue } else { Color::TRANSPARENT }));
    let mut said = col().grow(1.0).min_w(0.0).gap(3.0)
        .child(text(name).font(font(500.0, 12.5, 18.0)).color(if on { theme::ink() } else { ui.text_primary }))
        .child(small(ui, means).wrap());
    if let Some(extra) = extra.filter(|_| on) {
        said = said.child(extra.mt(4.0));
    }
    row().w_full().px(12.0).py(10.0).gap(12.0).items_start().radius(6.0)
        .fill(if on { ui.accent_blue.alpha(0.08) } else { Color::TRANSPARENT })
        .border(1.0, if on { ui.accent_blue.alpha(0.6) } else { ui.border })
        .hover(theme::ink().alpha(0.03)).cursor(Cursor::Pointer).role("radio").checked(on).label(name)
        .child(mark).child(said)
}

/// The fourth way: Chrome itself, through the extension. It cannot be chosen while no
/// extension is connected, and says why; chosen, it lists what Chrome will not send as the
/// draft has it, before anything is sent.
fn chrome_way(s: &WinState, ui: &Ui, open: &OpenDraft) -> El {
    let on = open.draft.identity == Identity::Chrome;
    let unavailable = s.chrome_unavailable();
    let browser = s.status.bridge.as_ref().and_then(|bridge| bridge.browser.clone()).unwrap_or_else(|| "Chrome".into());
    let means = match &unavailable {
        Some(why) if !on => why.clone(),
        _ => format!("{browser} makes the request itself, through the extension: with the cookies it holds, its own TLS and HTTP stack. With the extension's switch on it passes through the proxy and is recorded like any other exchange; otherwise the answer is shown as the extension saw it."),
    };
    let mut limits = col().w_full().gap(4.0).child(small(ui, "Chrome will not send this request exactly as written:").color(ui.text_primary));
    for line in open.draft.chrome_limits() {
        limits = limits.child(row().w_full().gap(7.0).items_start()
            .child(text("•").font(font(400.0, 11.5, 16.0)).color(ui.accent_amber))
            .child(small(ui, line).wrap().selectable(true).grow(1.0).min_w(0.0)));
    }
    if let Some(why) = unavailable.as_ref().filter(|_| on) {
        limits = limits.child(small(ui, why.clone()).color(ui.accent_red).wrap().pt(4.0));
    }
    let way = way(ui, on, "Chrome (extension)", means, Some(limits)).key("compose-identity-chrome");
    match unavailable {
        // Not to be chosen now; one that is chosen already stays, with the reason.
        Some(_) if !on => way.disabled(true).opacity(0.55),
        _ => way.on_press(|s: &mut WinState| with(s, |open| open.set_identity(Identity::Chrome))),
    }
}

fn identity(s: &WinState, ui: &Ui, open: &OpenDraft) -> El {
    let d = &open.draft;
    let here = d.from_session.as_deref() == Some(s.model.dir()) && !s.model.dir().as_os_str().is_empty();
    let recorded = match d.from_seq {
        Some(seq) if here => format!("As the client that sent exchange {seq}: the proxy rebuilds it from that connection's record (its ClientHello, its HTTP/2 opening) and says on the answer whether the site saw the same."),
        Some(seq) => format!("Exchange {seq}, which this request was made from, is in another session than the one the proxy records now. It is sent as the proxy sends a request without a client."),
        None => "This request was not made from a recorded exchange: it is sent as the proxy sends a request without a client (plain, unless the proxy was started with a profile).".to_string(),
    };
    let mut conn_chips = row().w_full().gap(4.0).flex_wrap();
    for (id, label) in s.model.connections().into_iter().take(8) {
        conn_chips = conn_chips.child(chip(ui, &format!("{id} · {label}"), d.identity == Identity::MirrorOf(id))
            .on_press(move |s: &mut WinState| with(s, |open| open.set_identity(Identity::MirrorOf(id)))));
    }
    let mirror = col().w_full().gap(8.0)
        .child(row().gap(8.0).center_y().child(small(ui, "Connection")).child(boxed(ui, field(ui, &open.edits.mirror, Slot::Mirror, "number", false).key("compose-mirror")).w(90.0)))
        .child(conn_chips);
    let mut names = row().w_full().gap(4.0).flex_wrap();
    let all = geist_core::upstream::profile_names();
    for family in ["chrome_", "firefox_", "safari_", "edge_", "okhttp_"] {
        if let Some(newest) = all.iter().rfind(|name| name.starts_with(family)).cloned() {
            let pick = newest.clone();
            names = names.child(chip(ui, &newest, d.identity == Identity::Profile(newest.clone()))
                .on_press(move |s: &mut WinState| with(s, |open| open.set_identity(Identity::Profile(pick.clone())))));
        }
    }
    let profile = col().w_full().gap(8.0)
        .child(row().gap(8.0).center_y().child(small(ui, "Profile")).child(boxed(ui, field(ui, &open.edits.profile, Slot::Profile, "chrome_149", false).key("compose-profile")).w(190.0)))
        .child(names);
    let version = |label: &str, proto: Option<&'static str>| {
        chip(ui, label, d.proto.as_deref() == proto).on_press(move |s: &mut WinState| with(s, |open| open.draft.proto = proto.map(str::to_string)))
    };
    col().w_full().gap(8.0)
        .child(title(ui, "The site sees"))
        .child(way(ui, d.identity == Identity::AsRecorded, "As recorded", recorded, None)
            .on_press(|s: &mut WinState| with(s, |open| open.set_identity(Identity::AsRecorded))))
        .child(way(ui, matches!(d.identity, Identity::MirrorOf(_)), "Mirror of a connection", "The client of a connection of the running session, rebuilt from its record.".into(), Some(mirror))
            .on_press(|s: &mut WinState| with(s, |open| {
                if !matches!(open.draft.identity, Identity::MirrorOf(_)) {
                    open.set_identity(Identity::MirrorOf(0));
                }
            })))
        .child(way(ui, matches!(d.identity, Identity::Profile(_)), "Profile", "A built-in browser profile: its TLS and HTTP/2 fingerprint, whatever the headers say.".into(), Some(profile))
            .on_press(|s: &mut WinState| with(s, |open| {
                if !matches!(open.draft.identity, Identity::Profile(_)) {
                    open.set_identity(Identity::Profile(String::new()));
                }
            })))
        .child(way(ui, d.identity == Identity::Plain, "Plain", "No emulation: the upstream library's own handshake.".into(), None)
            .on_press(|s: &mut WinState| with(s, |open| open.set_identity(Identity::Plain))))
        .child(chrome_way(s, ui, open))
        .child(title(ui, "HTTP version").pt(10.0))
        .child(row().gap(4.0).center_y()
            .child(version("The site chooses", None))
            .child(version("HTTP/1.1", Some("http/1.1")))
            .child(version("HTTP/2", Some("h2"))))
        .child(small(ui, "HTTP/2 needs an https:// URL. With no choice made, the site picks among what the identity offers.").wrap())
}

fn editor(s: &WinState, ui: &Rc<Ui>, layer: &mut Vec<El>) -> El {
    let c = &s.compose;
    let frame = col().grow(1.25).min_w(0.0).h_full().child(draft_tabs(s, ui));
    let Some(open) = c.current() else { return frame.child(theme::swapped("compose-nothing-open", nothing_open(ui))) };
    let d = &open.draft;

    let name = row().w_full().gap(8.0).center_y()
        .child(row().h(28.0).grow(1.0).min_w(0.0).center_y()
            .child(text_input(&open.edits.name, font(600.0, 14.0, 20.0)).single_line().key("compose-name")
                .cursor(Cursor::Text).color(theme::ink()).placeholder(d.title(), ui.text_muted).label("Name")
                .grow(1.0).min_w(0.0).h(20.0)
                .on_edit(|s: &mut WinState| s.compose.edit(Slot::Name))
                .on_input_change(typed)))
        .child(tool_button(ui, "Copy as cURL", false).key("compose-copy-curl").help("Copy a cURL command that sends this request")
            .on_press_tx(|s: &mut WinState, tx: &mut Tx| {
                if let Some(open) = s.compose.current() {
                    let made = open.curl();
                    tx.copy(made.command);
                    s.compose.notice = made.note.map_or_else(|| "Copied as a cURL command.".to_string(), |note| format!("Copied as a cURL command. {note}"));
                }
            }))
        .child(tool_button(ui, "Save  ⌘S", false).key("compose-save").help("Keep this request in the list on the left").on_press(|s: &mut WinState| s.compose.save_current(0)));

    let count = |n: usize| if n == 0 { String::new() } else { format!("  {n}") };
    let on = |fields: &[Field]| fields.iter().filter(|f| f.on && !(f.name.is_empty() && f.value.is_empty())).count();
    let mut sections = row().w_full().gap(4.0).center_y();
    for (section, label) in [
        (Section::Params, format!("Params{}", count(on(&d.params)))),
        (Section::Headers, format!("Headers{}", count(on(&d.headers)))),
        (Section::Body, format!("Body{}", if d.body == Body::None { "" } else { "  •" })),
        (Section::Identity, "Identity".to_string()),
    ] {
        sections = sections.child(tool_button(ui, &label, open.section == section).role("tab").on_press(move |s: &mut WinState| with(s, |open| open.section = section)));
    }

    let mut top = col().w_full().px(14.0).pt(12.0).pb(10.0).gap(10.0)
        .child(name)
        .child(url_line(s, ui, open, layer));
    if let Some(command) = &c.paste_offer {
        top = top.child(paste_offer(ui, command));
    }
    if d.identity == Identity::Chrome {
        let said = match d.chrome_losses() {
            0 => "Sent through Chrome: its cookies, its TLS and HTTP stack. The head's order and Chrome's own headers are Chrome's.".to_string(),
            1 => "Sent through Chrome: 1 thing of this request is not sent as written. Identity says which.".to_string(),
            n => format!("Sent through Chrome: {n} things of this request are not sent as written. Identity lists them."),
        };
        top = top.child(row().key("compose-chrome-strip").w_full().px(10.0).py(6.0).gap(8.0).center_y().radius(5.0)
            .fill(ui.accent_amber.alpha(0.10)).border(1.0, ui.accent_amber.alpha(0.5))
            .cursor(Cursor::Pointer).role("button").label("What Chrome will not send as written")
            .on_press(|s: &mut WinState| with(s, |open| open.section = Section::Identity))
            .child(small(ui, said).color(theme::ink()).wrap().grow(1.0).min_w(0.0)));
    }
    top = top.child(sections);

    let key = format!("compose-section-{}-{:?}", d.id, open.section);
    let content = match open.section {
        // The body's box fills the section and scrolls by itself.
        Section::Body => el().w_full().grow(1.0).min_h(0.0).padding(14.0).child(theme::swapped(format!("compose-body-of-{}-{:?}", d.id, open.body_kind()), body(ui, open))),
        section => {
            let inner = match section {
                Section::Params => params(ui, open),
                Section::Headers => headers(s, ui, open),
                _ => identity(s, ui, open),
            };
            el().w_full().grow(1.0).min_h(0.0).child(scroll(ui, col().key(key).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).padding(14.0).child(inner)))
        }
    };
    // Another draft is another editor, and another section another content: shown at once,
    // with nothing of the one before in it.
    let (top, content) = (theme::swapped(format!("compose-top-{}", d.id), top), theme::swapped(format!("compose-content-{}-{:?}", d.id, open.section), content));
    let mut frame = frame.child(top).child(el().w_full().h(1.0).fill(ui.border)).child(content);
    if !c.notice.is_empty() {
        frame = frame.child(row().w_full().px(14.0).py(7.0).gap(8.0).center_y().border_sides([1.0, 0.0, 0.0, 0.0], ui.border).fill(ui.bg_secondary)
            .child(small(ui, c.notice.clone()).wrap().selectable(true).grow(1.0).min_w(0.0))
            .child(mini(ui, "×", "Dismiss").size(18.0, 18.0).on_press(|s: &mut WinState| s.compose.notice.clear())));
    }
    frame
}

// ── The answer ──────────────────────────────────────────────────────────────────────────────

/// How much of a body that was not recorded is shown: it is in no file to be opened elsewhere.
const DIRECT_SHOWN: usize = 256 * 1024;

/// An answer the proxy did not record, as the extension reported it: the head `fetch`
/// let it see, then the body as text.
fn direct_answer(ui: &Ui, direct: &DirectAnswer, draft: u64) -> El {
    let mut lines = col().w_full().gap(2.0);
    if !direct.url.is_empty() {
        lines = lines.child(text(direct.url.clone()).font(mono(11.5)).color(ui.text_muted).wrap_anywhere().selectable(true));
    }
    for (name, value) in &direct.headers {
        lines = lines.child(row().w_full().gap(8.0).items_start()
            .child(text(format!("{name}:")).font(mono(11.5)).color(ui.accent_blue))
            .child(text(value.clone()).font(mono(11.5)).color(ui.text_primary).wrap_anywhere().selectable(true).grow(1.0).min_w(0.0)));
    }
    lines = lines.child(small(ui, "As fetch shows a response to an extension: names in lower case, and never Set-Cookie.").wrap().pt(4.0));
    let shown = &direct.body[..direct.body.len().min(DIRECT_SHOWN)];
    let body = match shown {
        [] => small(ui, "The answer has no body."),
        bytes if super::draft::is_text(bytes) => text(String::from_utf8_lossy(bytes).into_owned()).font(mono(12.0)).color(theme::ink()).wrap_anywhere().selectable(true).w_full(),
        bytes => small(ui, format!("The body is not text ({}).", crate::window::size_label(bytes.len() as u64))),
    };
    let mut all = col().key(format!("compose-direct-{draft}")).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).padding(14.0).gap(12.0)
        .child(title(ui, "Response headers"))
        .child(lines)
        .child(title(ui, "Body"))
        .child(body);
    if direct.body.len() > DIRECT_SHOWN {
        all = all.child(small(ui, format!("The first {} of {} are shown.", crate::window::size_label(DIRECT_SHOWN as u64), crate::window::size_label(direct.body.len() as u64))));
    }
    el().w_full().grow(1.0).min_h(0.0).child(scroll(ui, all))
}

fn answer(s: &WinState, ui: &Rc<Ui>) -> El {
    // Keyed by the draft and by what there is of its answer: each is a pane of its own.
    let what = s.compose.current().map_or("none".to_string(), |open| {
        format!("{}-{}", open.draft.id, match open.answer.as_ref().map(|answer| &answer.state) {
            None => "unsent".to_string(),
            Some(AnswerState::Sending) => "sending".to_string(),
            Some(AnswerState::Refused(_)) => "refused".to_string(),
            Some(AnswerState::Begun(seq)) => format!("exchange-{seq}"),
            Some(AnswerState::Direct(_)) => "direct".to_string(),
        })
    });
    let pane = theme::swapped(format!("compose-answer-{what}"), col().grow(1.0).min_w(0.0).h_full().fill(ui.bg_primary));
    let middle = |what: &str| el().w_full().grow(1.0).min_h(0.0).center().px(36.0).child(text(what).font(font(400.0, 13.0, 19.0)).color(ui.text_muted).w_full().wrap().align(Align::Center).selectable(true));
    let Some(open) = s.compose.current() else { return pane.child(middle("The answer to what you send is shown here.")) };
    let (Some(answer), Some((line, wrong))) = (&open.answer, s.answer_line(open)) else {
        return pane.child(middle("Not sent yet. Send (⌘↵) and the answer is shown here: its status, its body, its cookies and how long it took."));
    };
    let entry = match answer.state {
        AnswerState::Begun(seq) if answer.session == s.model.dir() => s.model.entry(seq),
        _ => None,
    };
    let ink = match (entry, wrong) {
        (_, true) => ui.accent_red,
        (Some(entry), false) if !entry.in_flight => outcome_ink(ui, entry),
        _ => ui.text_muted,
    };
    let mut head = col().w_full().px(14.0).pt(12.0).pb(10.0).gap(8.0).border_sides([0.0, 0.0, 1.0, 0.0], ui.border);
    let mut first = row().w_full().h(26.0).gap(10.0).center_y().child(title(ui, "Answer").grow(1.0));
    if let (AnswerState::Begun(seq), Some(_)) = (&answer.state, entry) {
        let seq = *seq;
        first = first.child(small(ui, format!("exchange {seq}")))
            .child(tool_button(ui, "Show in Traffic", false).key("compose-show").help("Select this exchange in the list").on_press(move |s: &mut WinState| s.show_in_traffic(seq)));
    }
    head = head.child(first);
    if let AnswerState::Direct(direct) = &answer.state {
        head = head.child(text(line).font(font(600.0, 13.0, 18.0)).color(theme::ink()).wrap().selectable(true))
            .child(small(ui, "Switch the extension's proxy switch on (its popup) and send again to have it recorded, with the request as it really went out.").color(ui.accent_amber).wrap());
        if let Some(said) = &answer.said {
            head = head.child(small(ui, said.clone()).wrap().selectable(true));
        }
        return pane.child(head).child(direct_answer(ui, direct, open.draft.id));
    }
    let AnswerState::Begun(seq) = answer.state else {
        // Nothing was sent, or nothing is known yet: the one thing to say fills the pane.
        return pane.child(head).child(el().w_full().grow(1.0).min_h(0.0).center().px(36.0)
            .child(text(line).font(font(if wrong { 500.0 } else { 400.0 }, 13.0, 19.0)).color(ink).w_full().wrap().align(Align::Center).selectable(true)));
    };
    head = head.child(text(line).font(font(600.0, 13.0, 18.0)).color(ink).wrap().selectable(true));
    if let Some(said) = &answer.said {
        head = head.child(small(ui, said.clone()).color(ui.accent_amber).wrap().selectable(true));
    }
    head = head.child(detail::tab_bar(ui, &ANSWER_TABS, open.answer_tab, |s, tab| with(s, |open| open.answer_tab = tab)));
    let conn = entry.and_then(|entry| entry.conn);
    pane.child(head).child(detail::tab_body(ui, &open.pane, "answer", &answer.session, seq, conn, open.answer_tab, |s| {
        let c = &mut s.compose;
        match c.open.get_mut(c.active) {
            Some(open) => &mut open.pane,
            None => &mut c.spare,
        }
    }))
}

/// The menu of a saved request or a folder: where the pointer was, or under the line.
fn item_menu(c: &Compose, ui: &Ui, target: Target, at: Option<rune::PointerPress>) -> Vec<El> {
    let line = |label: String, danger: bool| {
        row().w_full().h(28.0).px(10.0).center_y().radius(4.0).hover(theme::ink().alpha(0.06)).cursor(Cursor::Pointer).role("menuitem").label(label.clone())
            .child(text(label).font(font(500.0, 12.5, 16.0)).color(if danger { ui.accent_red } else { ui.text_primary }).truncate())
    };
    let done = |s: &mut WinState| s.compose.popup = None;
    let mut menu = col().key("compose-item-menu").w(220.0).padding(5.0).radius(6.0)
        .fill(ui.bg_elevated).border(1.0, ui.border_subtle).hit()
        .shadow(8.0, 24.0, Color::BLACK.alpha(0.35))
        .role("menu").label("Saved request").transition(rune::Transition::none())
        .modal(true, done);
    menu = match target {
        Target::Saved(id) => {
            menu = menu
                .child(line("Open".into(), false).on_press(move |s: &mut WinState| {
                    s.compose.open_saved(id);
                    done(s);
                }))
                .child(line("Rename".into(), false).on_press(move |s: &mut WinState| {
                    s.compose.start_rename(target);
                    done(s);
                }))
                .child(line("Duplicate".into(), false).on_press(move |s: &mut WinState| {
                    s.compose.duplicate(id);
                    done(s);
                }));
            let home = c.saved.find(id).map(|(folder, _)| folder);
            for (to, folder) in c.saved.folders.iter().enumerate().filter(|(to, _)| Some(*to) != home) {
                menu = menu.child(line(format!("Move to {}", folder.name), false).on_press(move |s: &mut WinState| {
                    s.compose.saved.move_to(id, to);
                    s.compose.write_saved();
                    done(s);
                }));
            }
            menu.child(el().w_full().h(1.0).my(4.0).fill(ui.border)).child(line("Delete".into(), true).on_press(move |s: &mut WinState| {
                s.compose.delete(target);
                done(s);
            }))
        }
        Target::Folder(folder) => {
            let holds = c.saved.folders.get(folder).map_or(0, |folder| folder.drafts.len());
            let delete = match holds {
                0 => "Delete folder".to_string(),
                1 => "Delete folder and its request".to_string(),
                n => format!("Delete folder and its {n} requests"),
            };
            menu.child(line("Rename".into(), false).on_press(move |s: &mut WinState| {
                s.compose.start_rename(target);
                done(s);
            }))
            .child(el().w_full().h(1.0).my(4.0).fill(ui.border))
            .child(line(delete, true).on_press(move |s: &mut WinState| {
                s.compose.delete(target);
                done(s);
            }))
        }
    };
    // Where the pointer was, or under its line; either way inside the window.
    match (at, target) {
        (Some(at), _) => theme::at_pointer(menu, "compose-item-menu", at).into(),
        (None, Target::Saved(id)) => vec![menu.anchored(saved_key(id), Side::Bottom, Align::End, 2.0)],
        (None, Target::Folder(folder)) => vec![menu.anchored(format!("compose-folder-{folder}"), Side::Bottom, Align::End, 2.0)],
    }
}

/// The Compose tab.
pub fn screen(s: &WinState, ui: &Rc<Ui>, layer: &mut Vec<El>) -> El {
    if let Some(Popup::Item(target, at)) = s.compose.popup {
        layer.extend(item_menu(&s.compose, ui, target, at));
    }
    row().w_full().grow(1.0).min_h(0.0)
        .child(sidebar(s, ui))
        .child(el().w(1.0).h_full().fill(ui.border))
        .child(editor(s, ui, layer))
        .child(el().w(1.0).h_full().fill(ui.border))
        .child(answer(s, ui))
}
