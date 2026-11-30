//! What the list offers for the exchanges that are selected: the menu of its rows, and
//! "Repeat…" with its three numbers.

use std::rc::Rc;

use rune::{Color, Cursor, El, TextEdit, Tx, col, el, row, text, text_input};
use geist_core::replay::{REPEAT_CONCURRENCY_MAX, REPEAT_MAX};

use crate::theme::{self, Ui, font, tool_button};
use crate::window::{RepeatDialog, WinState};

impl RepeatDialog {
    pub fn of(seqs: Vec<u64>) -> RepeatDialog {
        RepeatDialog { seqs, count: TextEdit::new("10"), concurrency: TextEdit::new("1"), delay: TextEdit::new("0"), error: String::new() }
    }

    /// The three numbers as typed: how often, how many at once, how many milliseconds
    /// between two starts. `Err` says which of them is not one, in the proxy's limits.
    pub fn numbers(&self) -> Result<(u32, u32, u64), String> {
        let number = |edit: &TextEdit, what: &str, least: u64, most: u64| match edit.text.trim().parse::<u64>() {
            Ok(n) if (least..=most).contains(&n) => Ok(n),
            _ => Err(format!("{what} must be a whole number from {least} to {most}")),
        };
        Ok((
            number(&self.count, "Count", 1, REPEAT_MAX as u64)? as u32,
            number(&self.concurrency, "At once", 1, REPEAT_CONCURRENCY_MAX as u64)? as u32,
            number(&self.delay, "Delay", 0, 600_000)?,
        ))
    }
}

impl WinState {
    /// "Repeat…" for what is selected.
    pub fn ask_repeat(&mut self) {
        let seqs = self.selection();
        self.context = None;
        if !seqs.is_empty() {
            self.repeat_dialog = Some(RepeatDialog::of(seqs));
        }
    }

    /// The dialog's "Repeat": sends when the numbers are numbers, and says which is not.
    pub fn confirm_repeat(&mut self) {
        let Some(dialog) = &mut self.repeat_dialog else { return };
        match dialog.numbers() {
            Ok((count, concurrency, delay)) => {
                let seqs = dialog.seqs.clone();
                self.repeat_dialog = None;
                self.repeat(seqs, count, concurrency, delay);
            }
            Err(why) => dialog.error = why,
        }
    }

    /// A cURL command for the request of exchange `seq`, as it was recorded.
    pub fn curl_of(&self, seq: u64) -> Result<String, String> {
        let reader = geist_core::session::Session::open(self.model.dir()).map_err(|e| e.to_string())?;
        let raw = reader.raw(seq).map_err(|e| format!("exchange {seq} has no request on record ({e})"))?;
        let body = std::fs::read(reader.request_body_path(seq)).unwrap_or_default();
        Ok(crate::compose::curl::render(&crate::compose::draft::Draft::from_entry(&raw, &body)))
    }
}

fn item(ui: &Ui, label: &str, keys: &str, enabled: bool) -> El {
    let line = row().w_full().h(28.0).px(10.0).gap(16.0).center_y().radius(4.0)
        .child(text(label).font(font(500.0, 12.5, 16.0)).color(if enabled { ui.text_primary } else { ui.text_muted.alpha(0.6) }).grow(1.0))
        .child(text(keys).font(font(400.0, 11.5, 14.0)).color(ui.text_muted));
    if enabled { line.hover(theme::ink().alpha(0.06)).cursor(Cursor::Pointer).role("menuitem").label(label) } else { line.disabled(true) }
}

/// The menu of the list's rows, where the pointer was.
pub fn context_menu(s: &WinState, ui: &Rc<Ui>, at: rune::PointerPress) -> El {
    let selection = s.selection();
    let many = selection.len() > 1;
    // A tunnel was never read: there is no request to send again.
    let requests = selection.iter().filter(|seq| s.model.entry(**seq).is_some_and(|e| e.proto != "tunnel")).count();
    let one = s.selected.filter(|seq| s.model.entry(*seq).is_some_and(|e| e.proto != "tunnel"));
    let repeat = if many { format!("Repeat {requests} requests") } else { "Repeat".to_string() };
    let mut menu = col().key("row-menu").w(250.0).padding(5.0).radius(6.0)
        .fill(ui.bg_elevated).border(1.0, ui.border_subtle).hit()
        .shadow(8.0, 24.0, Color::BLACK.alpha(0.35))
        .absolute(at.x, at.y)
        .role("menu").label("Exchange").transition(rune::Transition::none())
        .modal(true, |s: &mut WinState| s.context = None)
        .child(item(ui, &repeat, "⌘R", requests > 0).on_press(|s: &mut WinState| {
            s.context = None;
            s.repeat_selected();
        }))
        .child(item(ui, "Repeat…", "", requests > 0).on_press(|s: &mut WinState| s.ask_repeat()))
        .child(item(ui, "Edit in Compose", "⌘E", one.is_some()).on_press(move |s: &mut WinState| {
            s.context = None;
            if let Some(seq) = one {
                s.edit_in_compose(seq);
            }
        }))
        .child(el().w_full().h(1.0).my(4.0).fill(ui.border))
        .child(item(ui, "Copy as cURL", "", one.is_some()).on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
            s.context = None;
            match one.map(|seq| s.curl_of(seq)) {
                Some(Ok(command)) => tx.copy(command),
                Some(Err(why)) => s.status.error = why,
                None => {}
            }
        }));
    if let Some(url) = s.selected.and_then(|seq| s.model.entry(seq)).map(|e| e.url.clone()).filter(|url| !url.is_empty()) {
        menu = menu.child(item(ui, "Copy URL", "", true).on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
            s.context = None;
            tx.copy(url.clone());
        }));
    }
    menu
}

/// "Repeat…": the three numbers, over the dimmed window.
pub fn repeat_dialog(ui: &Rc<Ui>, dialog: &RepeatDialog) -> El {
    type Access = fn(&mut RepeatDialog) -> &mut TextEdit;
    let number = |label: &str, hint: &str, edit: &TextEdit, key: &str, access: Access, first: bool| {
        let mut input = text_input(edit, font(400.0, 13.0, 18.0)).single_line().key(key.to_string())
            .cursor(Cursor::Text).color(theme::ink()).label(label).grow(1.0).min_w(0.0).h(18.0)
            .on_edit(move |s: &mut WinState| match &mut s.repeat_dialog {
                Some(dialog) => access(dialog),
                None => &mut s.compose.scratch,
            })
            .on_submit(|s: &mut WinState, _: &mut Tx| s.confirm_repeat());
        if first {
            input = input.autofocus();
        }
        row().w_full().gap(12.0).center_y()
            .child(el().w(74.0).child(text(label).font(font(500.0, 12.5, 18.0)).color(ui.text_primary)))
            .child(row().w(90.0).h(30.0).px(10.0).center_y().radius(5.0).fill(ui.bg_primary).border(1.0, ui.border_subtle).hover_border(ui.accent_blue).child(input))
            .child(text(hint).font(font(400.0, 11.5, 16.0)).color(ui.text_muted).grow(1.0).min_w(0.0).wrap())
    };
    let what = match dialog.seqs.as_slice() {
        [seq] => format!("Exchange {seq} is sent again, as the client that sent it."),
        seqs => format!("{} exchanges are sent again, each as the client that sent it, in the order they were recorded in.", seqs.len()),
    };
    let mut body = col().w_full().gap(12.0)
        .child(text("Repeat").font(font(600.0, 15.0, 22.0)).color(theme::ink()))
        .child(text(what).font(font(400.0, 12.5, 19.0)).color(ui.text_muted).wrap())
        .child(number("Count", &format!("times each, at most {REPEAT_MAX}"), &dialog.count, "repeat-count", |d| &mut d.count, true))
        .child(number("At once", &format!("in flight together, at most {REPEAT_CONCURRENCY_MAX}"), &dialog.concurrency, "repeat-concurrency", |d| &mut d.concurrency, false))
        .child(number("Delay", "milliseconds between one start and the next", &dialog.delay, "repeat-delay", |d| &mut d.delay, false));
    if !dialog.error.is_empty() {
        body = body.child(text(dialog.error.clone()).font(font(500.0, 12.0, 16.0)).color(ui.accent_red).wrap());
    }
    let send = el().h(30.0).px(16.0).center().radius(5.0).fill(ui.accent_blue).hover(theme::ink().alpha(0.10))
        .cursor(Cursor::Pointer).role("button").label("Repeat").key("repeat-confirm")
        .on_press(|s: &mut WinState| s.confirm_repeat())
        .child(text("Repeat").font(font(600.0, 12.5, 16.0)).color(Color::WHITE));
    body = body.child(row().w_full().gap(8.0).justify_end().pt(6.0)
        .child(tool_button(ui, "Cancel", false).h(30.0).on_press(|s: &mut WinState| s.repeat_dialog = None))
        .child(send));
    let sheet = col().key("repeat-dialog").w(460.0).padding(22.0).radius(8.0)
        .fill(ui.bg_secondary).border(1.0, ui.border_subtle).hit()
        .shadow(12.0, 40.0, Color::BLACK.alpha(0.5))
        .role("dialog").label("Repeat")
        .modal(true, |s: &mut WinState| s.repeat_dialog = None)
        .child(body);
    el().key("repeat-backdrop").pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).center()
        .fill(Color::BLACK.alpha(0.55)).no_window_drag()
        .child(sheet)
}
