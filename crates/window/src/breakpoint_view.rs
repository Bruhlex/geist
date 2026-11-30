//! How a held exchange is drawn: in place of the detail tabs, what is held, since when and
//! for how much longer, its head and body to be changed, and the buttons that let it go.
//!
//! The header lines and the body are the Compose tab's own editor parts
//! ([`crate::compose::view::rows`], [`crate::compose::view::text_box`]) on this pane's
//! fields.

use std::rc::Rc;

use rune::{Cursor, El, TextEdit, Tx, col, el, row, text, text_input};

use crate::breakpoint_ui::{BodyState, BreakEdit, Slot, left_label};
use crate::compose::view::{Rows, mini, primary, rows, small, text_box, title};
use crate::model::HoldPhase;
use crate::rules_view::pause_mark;
use crate::layout_ui::{self, Handle};
use crate::parts;
use crate::theme::{self, PAD, SetIn, Ui, scroll, tool_button};
use crate::window::{WinState, size_label};

/// The hold the pane is for, by its number; `0` (which no hold has) when none is shown.
fn shown(s: &WinState) -> u64 {
    s.shown_item().map_or(0, |item| item.id)
}

/// Does `change` to the pane that is shown.
fn with(s: &mut WinState, change: impl FnOnce(&mut BreakEdit)) {
    let id = shown(s);
    if let Some(edit) = s.held.edits.get_mut(&id) {
        change(edit);
    }
}

fn typed(s: &mut WinState, _: &mut Tx) {
    with(s, BreakEdit::absorb);
}

/// The header lines of what is held, as the rows of the Compose editor.
const HEADERS: Rows = Rows {
    key: "held-header",
    edit: |s, at, value| {
        let id = shown(s);
        s.held.edit(id, Slot::Header(at, value))
    },
    typed,
    toggle: |s, at| with(s, |edit| edit.toggle_row(at)),
    shift: |s, at, by| with(s, |edit| edit.move_row(at, by)),
    remove: |s, at| with(s, |edit| edit.remove_row(at)),
    add: |s| with(s, BreakEdit::add_row),
};

/// A single-line field of the pane.
fn field(ui: &Ui, edit: &TextEdit, slot: Slot, hint: &str) -> El {
    text_input(edit, theme::data()).single_line().key(format!("held-{slot:?}"))
        .cursor(Cursor::Text).color(theme::ink())
        .placeholder(hint, ui.text_faint).label(hint)
        .grow(1.0).min_w(0.0).h(18.0)
        .on_edit(move |s: &mut WinState| {
            let id = shown(s);
            s.held.edit(id, slot)
        })
        .on_input_change(typed)
}

fn boxed(ui: &Ui, inner: El) -> El {
    parts::field_box(ui, inner).h(32.0).px(10.0)
}

/// The line that says a hold has ended, where its pane was.
pub fn notice(ui: &Ui, said: &str) -> El {
    parts::banner(ui.accent_amber).key("held-notice")
        .child(text(said.to_string()).set_in(theme::label()).color(theme::ink()).wrap().selectable(true).grow(1.0).min_w(0.0))
        .child(mini(ui, "×", "Dismiss").on_press(|s: &mut WinState| s.held.notice = None))
}

/// The time of day of an RFC 3339 stamp: `10:14:02`.
fn time_of_day(stamp: &str) -> &str {
    stamp.get(11..19).unwrap_or(stamp)
}

/// The body of what is held: to be changed when the proxy read it whole and it is text.
fn body(s: &WinState, ui: &Ui, edit: &BreakEdit) -> El {
    let item = &edit.item;
    let mut head = row().w_full().gap(8.0).center_y().child(title(ui, "Body").grow(1.0));
    let content = match edit.body_state {
        BodyState::TooLarge => small(ui, "Too large to edit: it will pass through as it is. Its content-length, transfer-encoding and content-encoding lines must stay as they are.").color(ui.accent_amber).wrap().key("held-body-too-large"),
        BodyState::Binary(bytes) => small(ui, format!("The body is not text ({}): it goes on as it is.", size_label(bytes as u64))).wrap(),
        BodyState::Loading => small(ui, format!("The body ({}) is being asked of the proxy. Until it is here it goes on as it is.", size_label(item.body_length.unwrap_or(0)))).wrap().key("held-body-loading"),
        BodyState::Text => {
            if !edit.body.text.is_empty() {
                head = head.child(text(size_label(edit.body.text.len() as u64)).set_in(theme::data_small()).color(ui.text_muted));
            }
            if edit.json {
                head = head.child(tool_button(ui, "Format JSON", false).key("held-format").help("Indent the body; it goes on as it then stands").on_press(|s: &mut WinState| {
                    with(s, |edit| {
                        if let Err(why) = edit.format_json() {
                            edit.error = why;
                        }
                    })
                }));
            }
            let hint = if item.body.is_none() { "No body. What you type here is sent as its body." } else { "The body, as it is to go on" };
            let input = text_input(&edit.body, theme::data()).key("held-body").w_full().cursor(Cursor::Text)
                .color(theme::ink()).placeholder(hint, ui.text_faint).label("Body")
                .on_edit(|s: &mut WinState| {
                    let id = shown(s);
                    s.held.edit(id, Slot::Body)
                })
                .on_input_change(typed);
            // As high as it was last made: the edge under it is dragged.
            col().w_full()
                .child(el().w_full().h(s.split_size(Handle::HeldBody)).child(col().w_full().h_full().child(text_box(ui, &format!("held-body-scroll-{}", item.id), input))))
                .child(layout_ui::grip(s, ui, Handle::HeldBody).w_full())
        }
    };
    let mut all = col().w_full().gap(8.0).child(head);
    if let Some(coding) = item.decoded_from.as_ref().filter(|_| edit.body_state == BodyState::Text) {
        all = all.child(small(ui, format!("Shown decoded from {coding}. It goes on without the coding: content-encoding is taken out and content-length follows the body.")).color(ui.accent_amber).wrap().key("held-body-decoded"));
    }
    all.child(content)
}

/// The pane of a held exchange, in place of the detail tabs.
pub fn pane(s: &WinState, ui: &Rc<Ui>, edit: &BreakEdit) -> El {
    let item = &edit.item;
    let id = item.id;
    let request = item.phase == HoldPhase::Request;
    let rule = match s.rules.describe_id(&item.rule) {
        Some(what) => format!("{} · {what}", item.rule),
        None => item.rule.clone(),
    };
    let mut when = format!("Held since {}", time_of_day(&item.since));
    match item.left_ms(s.held.now()) {
        Some(0) => when.push_str(" · its time is up: it goes on as it is"),
        Some(left) => when.push_str(&format!(" · goes on by itself, unchanged, in {}", left_label(left))),
        None => {}
    }
    let what = if item.seq == 0 { "not recorded".to_string() } else { format!("exchange {}", item.seq) };
    let mut head = col().key("held-head").w_full().px(PAD).py(12.0).gap(8.0).border_sides([0.0, 0.0, 1.0, 0.0], ui.border).fill(ui.accent_amber.alpha(0.06))
        .child(row().w_full().gap(9.0).center_y()
            .child(pause_mark(ui))
            .child(text(if request { "Held at the request" } else { "Held at the response" }).set_in(theme::heading()).color(theme::ink()).grow(1.0))
            .child(parts::fact(ui, what, None)))
        .child(text(item.standing()).set_in(theme::body()).color(ui.text_primary).wrap())
        .child(text(rule).set_in(theme::data_small()).color(ui.text_secondary).wrap_anywhere().selectable(true))
        .child(small(ui, when).key("held-when"));

    let changed = edit.changed();
    let execute = primary(ui, if edit.busy { "Executing…" } else if changed { "Execute with changes" } else { "Execute" }, "⌘↵").key("held-execute")
        .opacity(if edit.busy { 0.6 } else { 1.0 })
        .help(if changed { "Let it go on with what was changed here" } else { "Let it go on exactly as it came" })
        .on_press(move |s: &mut WinState| s.execute_held(id));
    let abort = parts::danger(ui, "Abort").key("held-abort")
        .help(if request { "End it here: nothing is sent to the site, and the client's connection is closed" } else { "End it here: nothing of the response reaches the client" })
        .on_press(move |s: &mut WinState| s.abort_held(id));
    let mut buttons = row().w_full().gap(8.0).center_y().child(execute).child(abort).child(el().grow(1.0));
    let held = s.held.list.len();
    if held > 1 {
        buttons = buttons.child(tool_button(ui, &format!("Execute all {held}"), false).key("held-execute-all").h(30.0).px(14.0)
            .help("Let every held exchange go on: those changed in their panes with their changes, the others as they came")
            .on_press(|s: &mut WinState| s.execute_all_held()));
    }
    head = head.child(buttons);
    let error = [&edit.error, &s.held.error, &s.held.list_error].into_iter().find(|said| !said.is_empty()).unwrap_or(&edit.error);
    if !error.is_empty() {
        head = head.child(parts::banner(ui.accent_red).child(text(error.clone()).key("held-error").set_in(theme::label()).color(ui.accent_red).wrap().selectable(true).grow(1.0).min_w(0.0)));
    }

    // The first line of what is held: a request's method and URL, a response's status.
    let first = if request {
        row().w_full().gap(8.0).center_y()
            .child(boxed(ui, field(ui, &edit.method, Slot::Method, "GET")).w(108.0))
            .child(boxed(ui, field(ui, &edit.url, Slot::Url, "https://host/path")).grow(1.0).min_w(0.0))
    } else {
        row().w_full().gap(10.0).center_y()
            .child(small(ui, "Status"))
            .child(boxed(ui, field(ui, &edit.status, Slot::Status, "200")).w(84.0))
            .child(text(format!("{} {}", item.method, item.url)).set_in(theme::data_small()).color(ui.text_muted).truncate().grow(1.0).min_w(0.0).help("The request this is the response to: it has left and cannot be changed any more"))
    };
    let mut lines = col().w_full().gap(6.0).child(title(ui, if request { "Request headers" } else { "Response headers" }));
    // An HTTP/2 request's pseudo-headers: read-only, as the method and URL above make them.
    let pseudo = edit.pseudo_shown();
    if !pseudo.is_empty() {
        let mut shown = col().key("held-pseudo").w_full().gap(2.0).px(10.0);
        for (name, value) in pseudo {
            shown = shown.child(text(format!("{name}: {value}")).set_in(theme::data_small()).color(ui.text_muted).wrap_anywhere().selectable(true));
        }
        lines = lines.child(shown.help("HTTP/2 pseudo-headers: they follow the method and the URL, and are not edited as lines"));
    }
    let lines = lines
        .child(rows(ui, HEADERS, &edit.headers, &edit.header_edits, ("Header-Name", "value"), "Add header"))
        .child(small(ui, "They go on in this order. A line that is switched off is left out.").wrap());
    let content = col().key(format!("held-scroll-{id}")).pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).padding(PAD).gap(16.0)
        .child(first)
        .child(lines)
        .child(body(s, ui, edit));
    // Another hold is another pane: nothing of the one before stays.
    theme::swapped(format!("held-pane-{id}"), col().grow(1.0).min_w(0.0).h_full()
        .child(head)
        .child(el().w_full().grow(1.0).min_h(0.0).child(scroll(ui, content))))
}
