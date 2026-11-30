//! What the list offers for the exchanges that are selected: the menu of its rows (send
//! again, copy, mark) and "Repeat…" with its three numbers; and the "Certificate…" panel
//! of the toolbar's menu.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use rune::{Color, Cursor, El, TextEdit, Tx, col, el, row, text, text_input};
use geist_core::marks;
use geist_core::replay::{REPEAT_CONCURRENCY_MAX, REPEAT_MAX};

use crate::rules_ui::Preset;
use crate::theme::{self, Ui, at_pointer, font, mono, tool_button};
use crate::window::{MarkChange, RepeatDialog, WinState};

/// "Certificate…": where the proxy's certificate authority is to be had. The window only
/// says it: it installs nothing and trusts nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The page a device that uses the proxy opens.
    pub address: String,
    /// The certificate's file on this machine, when the window knows its directory.
    pub path: Option<PathBuf>,
    /// Whether that file is there.
    pub exists: bool,
    /// What makes this machine trust it, to be run in a terminal.
    pub install: String,
}

impl Certificate {
    pub fn of(config_dir: Option<&Path>) -> Certificate {
        let path = config_dir.map(|dir| dir.join("ca.pem"));
        Certificate {
            address: format!("http://{}/", geist_core::caserve::MAGIC_HOST),
            exists: path.as_ref().is_some_and(|path| path.is_file()),
            path,
            install: "geist ca install".to_string(),
        }
    }
}

/// "Chrome extension…": what the person needs to connect the extension, once. Whether one
/// is connected is not kept here: the panel reads that from the window's status as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The `extension/` folder to load in Chrome, when it was found.
    pub folder: Option<PathBuf>,
    /// The configuration directory the token is in, when the window knows it.
    pub config_dir: Option<PathBuf>,
}

/// The `extension/` folder: beside the sources this window was built from, else next to
/// (or above) the program itself.
fn extension_folder() -> Option<PathBuf> {
    let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension");
    let beside = std::env::current_exe().ok().into_iter().flat_map(|exe| exe.ancestors().skip(1).take(4).map(|dir| dir.join("extension")).collect::<Vec<_>>());
    std::iter::once(built).chain(beside).find(|dir| dir.join("manifest.json").is_file()).and_then(|dir| dir.canonicalize().ok())
}

impl Extension {
    pub fn of(config_dir: Option<&Path>) -> Extension {
        Extension { folder: extension_folder(), config_dir: config_dir.map(Path::to_path_buf) }
    }
}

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

    /// A cURL command for the request of exchange `seq`, as it was recorded: the command
    /// alone, for the tests.
    #[cfg(test)]
    pub fn curl_of(&self, seq: u64) -> Result<String, String> {
        self.curl_noted_of(seq).map(|made| made.command)
    }

    /// [`WinState::curl_of`], with what is to be said beside the command: a body that is
    /// not text is read by curl from the session's own file of it, which the note names.
    pub fn curl_noted_of(&self, seq: u64) -> Result<crate::compose::curl::Rendered, String> {
        let reader = geist_core::session::Session::open(self.model.dir()).map_err(|e| e.to_string())?;
        let raw = reader.raw(seq).map_err(|e| format!("exchange {seq} has no request on record ({e})"))?;
        let file = reader.request_body_path(seq);
        let body = crate::actions::recorded_body(&file).map_err(|e| format!("the request body of exchange {seq} cannot be read: {e}"))?;
        Ok(crate::compose::curl::render_noted(&crate::compose::draft::Draft::from_entry(&raw, &body), Some(&file)))
    }
}

fn item(ui: &Ui, label: &str, keys: &str, enabled: bool) -> El {
    let line = row().w_full().h(28.0).px(10.0).gap(16.0).center_y().radius(4.0)
        .child(text(label).font(font(500.0, 12.5, 16.0)).color(if enabled { ui.text_primary } else { ui.text_muted.alpha(0.6) }).grow(1.0))
        .child(text(keys).font(font(400.0, 11.5, 14.0)).color(ui.text_muted));
    if enabled { line.hover(theme::ink().alpha(0.06)).cursor(Cursor::Pointer).role("menuitem").label(label) } else { line.disabled(true) }
}

/// The colours of the menu, one round swatch each; the one every selected row has is
/// ringed. The last takes the colour off.
fn swatches(s: &WinState, ui: &Ui, selection: &[u64]) -> El {
    let entries = &s.model.marks().entries;
    let all_have = |colour: Option<&str>| selection.iter().all(|seq| entries.get(seq).and_then(|mark| mark.highlight.as_deref()) == colour);
    let mut line = row().w_full().h(30.0).px(10.0).gap(5.0).center_y()
        .child(text("Highlight").font(font(500.0, 12.5, 16.0)).color(ui.text_primary).grow(1.0));
    for (n, colour) in marks::COLOURS.into_iter().enumerate() {
        let name = format!("{}{} ({})", colour[..1].to_ascii_uppercase(), &colour[1..], n + 1);
        line = line.child(el().key(format!("row-menu-{colour}")).size(18.0, 18.0).center().radius(9.0)
            .border(1.5, if all_have(Some(colour)) { theme::ink() } else { Color::TRANSPARENT })
            .hover(theme::ink().alpha(0.10)).cursor(Cursor::Pointer).role("menuitem").label(name.clone()).help(name)
            .on_press(move |s: &mut WinState| s.mark(MarkChange::Highlight(Some(colour))))
            .child(el().size(12.0, 12.0).radius(6.0).fill(ui.highlight(colour))));
    }
    line.child(el().key("row-menu-no-colour").size(18.0, 18.0).center().radius(9.0)
        .hover(theme::ink().alpha(0.10)).cursor(Cursor::Pointer).role("menuitem").label("No highlight (0)").help("No highlight (0)")
        .on_press(|s: &mut WinState| s.mark(MarkChange::Highlight(None)))
        .child(text("×").font(font(500.0, 13.0, 14.0)).color(ui.text_muted)))
}

/// The menu of the list's rows, where the pointer was and inside the window.
pub fn context_menu(s: &WinState, ui: &Rc<Ui>, at: rune::PointerPress) -> [El; 2] {
    let selection = s.selection();
    let entries = &s.model.marks().entries;
    let bookmarked = !selection.is_empty() && selection.iter().all(|seq| entries.get(seq).is_some_and(|mark| mark.bookmark));
    let struck = !selection.is_empty() && selection.iter().all(|seq| entries.get(seq).is_some_and(|mark| mark.strike));
    let many = selection.len() > 1;
    // A tunnel was never read: there is no request to send again.
    let requests = selection.iter().filter(|seq| s.model.entry(**seq).is_some_and(|e| e.proto != "tunnel")).count();
    let one = s.selected.filter(|seq| s.model.entry(*seq).is_some_and(|e| e.proto != "tunnel"));
    let repeat = if many { format!("Repeat {requests} requests") } else { "Repeat".to_string() };
    let mut menu = col().key("row-menu").w(304.0).padding(5.0).radius(6.0)
        .fill(ui.bg_elevated).border(1.0, ui.border_subtle).hit()
        .shadow(8.0, 24.0, Color::BLACK.alpha(0.35))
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
        .child(el().w_full().h(1.0).my(4.0).fill(ui.border));
    // A rule made from this exchange: its editor opens filled in, and nothing is set
    // until it is saved. A tunnel was not read: it can be blocked by its host, no more.
    let chosen = s.selected.and_then(|seq| s.model.entry(seq));
    for preset in Preset::ALL {
        let able = chosen.is_some_and(|e| preset.pattern(&e.url).is_some() && (e.proto != "tunnel" || preset == Preset::BlockHost));
        let seq = chosen.map(|e| e.seq);
        menu = menu.child(item(ui, preset.title(), "", able).key(format!("row-menu-{preset:?}")).on_press(move |s: &mut WinState| {
            if let Some(seq) = seq {
                s.rule_from_entry(seq, preset);
            }
        }));
    }
    menu = menu
        .child(el().w_full().h(1.0).my(4.0).fill(ui.border))
        .child(item(ui, "Copy as cURL", "", one.is_some()).on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
            s.context = None;
            match one.map(|seq| s.curl_noted_of(seq)) {
                Some(Ok(made)) => {
                    tx.copy(made.command);
                    s.status.error.clear();
                    s.status.notice = made.note.map_or_else(|| "Copied as a cURL command.".to_string(), |note| format!("Copied as a cURL command. {note}"));
                }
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
    // What is said about the rows: in `marks.json`, for the command line and the Data API too.
    menu = menu
        .child(el().w_full().h(1.0).my(4.0).fill(ui.border))
        .child(item(ui, if bookmarked { "Remove bookmark" } else { "Bookmark" }, "B", true).on_press(|s: &mut WinState| s.mark(MarkChange::Bookmark)))
        .child(swatches(s, ui, &selection))
        .child(item(ui, if struck { "Remove strikethrough" } else { "Strike through" }, "S", true).on_press(|s: &mut WinState| s.mark(MarkChange::Strike)));
    at_pointer(menu, "row-menu", at)
}

/// "Certificate…": where the certificate authority is to be had, over the dimmed window.
pub fn certificate_panel(ui: &Rc<Ui>, panel: &Certificate) -> El {
    let small = |t: &str| text(t).font(font(400.0, 11.5, 16.0)).color(ui.text_muted).wrap();
    // A thing to copy: what it is, the thing itself, and what can be done with it.
    let part = |title: &str, value: String, note: &str, buttons: El| {
        col().w_full().gap(6.0)
            .child(text(title).font(font(600.0, 12.5, 18.0)).color(ui.text_primary))
            .child(row().w_full().gap(8.0).center_y()
                .child(row().grow(1.0).min_w(0.0).min_h(30.0).px(10.0).py(6.0).center_y().radius(5.0).fill(ui.bg_primary).border(1.0, ui.border)
                    .child(text(value).font(mono(12.0)).color(theme::ink()).wrap_anywhere().selectable(true).grow(1.0).min_w(0.0)))
                .child(buttons))
            .child(small(note))
    };
    let copy = |label: &str, key: &str, what: String| {
        tool_button(ui, label, false).key(key.to_string()).h(30.0).on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
            tx.copy(what.clone());
            s.status.notice = "Copied.".into();
        })
    };
    let file = match &panel.path {
        Some(path) => {
            let (shown, reveal) = (path.to_string_lossy().into_owned(), path.clone());
            let note = if panel.exists {
                "The public certificate. The key beside it (ca.key) is what must stay on this machine; nothing here hands it out."
            } else {
                "Not there yet: the proxy makes it when it first starts (or `geist ca init`). A proxy started with --ca DIR keeps its own in that directory."
            };
            let mut buttons = row().gap(6.0).child(copy("Copy path", "certificate-copy-path", shown.clone()));
            if panel.exists {
                buttons = buttons.child(tool_button(ui, "Reveal in Finder", false).key("certificate-reveal").h(30.0).on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
                    if let Err(e) = tx.reveal_path(&reveal) {
                        s.status.error = format!("{} could not be shown in Finder: {e:?}", reveal.display());
                    }
                }));
            }
            part("The certificate on this Mac", shown, note, buttons)
        }
        None => part("The certificate on this Mac", "ca.pem in the proxy's config directory".into(), "`geist ca export` writes a copy wherever you say.", row()),
    };
    let body = col().w_full().gap(18.0)
        .child(col().w_full().gap(6.0)
            .child(text("Certificate").font(font(600.0, 15.0, 22.0)).color(theme::ink()))
            .child(text("The proxy reads TLS by answering with certificates of its own authority, so a client has to trust that authority. Here is where to get it. This window installs nothing and trusts nothing by itself.")
                .font(font(400.0, 12.5, 19.0)).color(ui.text_muted).wrap()))
        .child(part(
            "On a phone or another device",
            panel.address.clone(),
            "Set the device to use the proxy, then open this address in its browser: the proxy itself answers with the certificate and the steps for iOS, Android and macOS.",
            copy("Copy", "certificate-copy-address", panel.address.clone()),
        ))
        .child(file)
        .child(part(
            "Trust it on this Mac",
            panel.install.clone(),
            "Run it in a terminal. macOS asks you to confirm; `geist ca uninstall` takes the trust back.",
            copy("Copy", "certificate-copy-install", panel.install.clone()),
        ))
        .child(row().w_full().justify_end().pt(2.0)
            .child(tool_button(ui, "Done", false).key("certificate-done").h(30.0).on_press(|s: &mut WinState| s.certificate = None)));
    let sheet = col().key("certificate-dialog").w(580.0).padding(22.0).radius(8.0)
        .fill(ui.bg_secondary).border(1.0, ui.border_subtle).hit()
        .shadow(12.0, 40.0, Color::BLACK.alpha(0.5))
        .role("dialog").label("Certificate")
        .modal(true, |s: &mut WinState| s.certificate = None)
        .child(body);
    el().key("certificate-backdrop").pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).center()
        .fill(Color::BLACK.alpha(0.55)).no_window_drag()
        .child(sheet)
}

/// "Chrome extension…": where the bridge is, whether an extension is connected, the token
/// (copied, never shown) and how the extension gets into Chrome. Over the dimmed window.
pub fn extension_panel(ui: &Rc<Ui>, panel: &Extension, s: &WinState) -> El {
    let small = |t: &str| text(t).font(font(400.0, 11.5, 16.0)).color(ui.text_muted).wrap();
    let heading = |t: &str| text(t).font(font(600.0, 12.5, 18.0)).color(ui.text_primary);
    let boxed = |value: String| {
        row().grow(1.0).min_w(0.0).min_h(30.0).px(10.0).py(6.0).center_y().radius(5.0).fill(ui.bg_primary).border(1.0, ui.border)
            .child(text(value).font(mono(12.0)).color(theme::ink()).wrap_anywhere().selectable(true).grow(1.0).min_w(0.0))
    };
    // How it stands, in one line with a light.
    let (light, stands) = match (&s.status.bridge, s.proxy().is_some()) {
        (Some(bridge), _) if bridge.connected => (ui.accent_green, format!("{} is connected.", bridge.browser.as_deref().unwrap_or("An extension"))),
        (Some(_), _) => (ui.accent_amber, "No extension is connected yet.".to_string()),
        (None, true) => (ui.accent_red, "The proxy that is running has no bridge: start it with `geist run --bridge` (the window's own proxy has one).".to_string()),
        (None, false) => (ui.text_muted, "No proxy is running. Menu, Start proxy starts one with the bridge on.".to_string()),
    };
    let address = s.status.bridge.as_ref().map_or("127.0.0.1:7778 when the proxy runs".to_string(), |bridge| bridge.addr.clone());
    let state = col().w_full().gap(6.0)
        .child(heading("The bridge"))
        .child(row().w_full().gap(8.0).center_y()
            .child(boxed(address))
            .child(row().gap(7.0).center_y().child(el().size(8.0, 8.0).radius(4.0).fill(light)).child(text(stands).font(font(500.0, 12.0, 16.0)).color(theme::ink()).wrap()).grow(1.2).min_w(0.0)))
        .child(small("A WebSocket on this machine only. It lets in nothing but a Chrome extension that proves the token below; what the extension can be asked, only this window and the command line can ask."));

    let token_dir = panel.config_dir.clone();
    let mut copy_token = tool_button(ui, "Copy token", false).key("extension-copy-token").h(30.0);
    copy_token = match token_dir {
        Some(dir) => copy_token.on_press_tx(move |s: &mut WinState, tx: &mut Tx| match geist_core::bridge::load_or_create_token(&dir) {
            Ok(token) => {
                tx.copy(token);
                (s.status.notice, s.status.error) = ("Token copied. Paste it into the extension's options.".into(), String::new());
            }
            Err(e) => s.status.error = format!("the token could not be read: {e}"),
        }),
        None => copy_token.disabled(true),
    };
    let token_at = panel.config_dir.as_ref().map_or("bridge-token in the proxy's config directory".to_string(), |dir| geist_core::bridge::token_path(dir).to_string_lossy().into_owned());
    let token = col().w_full().gap(6.0)
        .child(heading("The token"))
        .child(row().w_full().gap(8.0).center_y().child(boxed(token_at)).child(copy_token))
        .child(small("Pasted once into the extension's options. It is not shown here and never travels: the extension and the proxy prove to each other that they have it. `geist bridge token --new` replaces it and disconnects every extension. A proxy started with --ca-dir keeps its own in that directory."));

    let folder = match &panel.folder {
        Some(folder) => {
            let (shown, reveal) = (folder.to_string_lossy().into_owned(), folder.clone());
            row().w_full().gap(8.0).center_y()
                .child(boxed(shown.clone()))
                .child(tool_button(ui, "Copy path", false).key("extension-copy-path").h(30.0).on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
                    tx.copy(shown.clone());
                    s.status.notice = "Copied.".into();
                }))
                .child(tool_button(ui, "Reveal in Finder", false).key("extension-reveal").h(30.0).on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
                    if let Err(e) = tx.reveal_path(&reveal) {
                        s.status.error = format!("{} could not be shown in Finder: {e:?}", reveal.display());
                    }
                }))
        }
        None => row().w_full().child(boxed("the extension/ folder of the Geist repository".into())),
    };
    let steps = [
        "1.  In Chrome, open chrome://extensions and switch on \"Developer mode\" (top right).",
        "2.  \"Load unpacked\", and choose the folder above.",
        "3.  Open the extension's options (its popup has the link), paste the token, Save.",
        "4.  The popup then says \"Connected\", and so does this panel. Its switch sends Chrome through the proxy.",
    ];
    let mut load = col().w_full().gap(6.0).child(heading("Load it into Chrome")).child(folder);
    for step in steps {
        load = load.child(text(step).font(font(400.0, 12.0, 17.0)).color(ui.text_primary).wrap());
    }
    load = load.child(small("This window does not install it and does not start Chrome. Reading cookies and sending requests need access to the sites, which the extension asks you for in its popup."));

    let body = col().w_full().gap(18.0)
        .child(col().w_full().gap(6.0)
            .child(text("Chrome extension").font(font(600.0, 15.0, 22.0)).color(theme::ink()))
            .child(text("With the extension, Chrome is a client the proxy can drive: one click in Chrome sends it through the proxy, and Compose can use the cookies Chrome holds and send a request through Chrome itself.")
                .font(font(400.0, 12.5, 19.0)).color(ui.text_muted).wrap()))
        .child(state)
        .child(token)
        .child(load)
        .child(row().w_full().justify_end().pt(2.0)
            .child(tool_button(ui, "Done", false).key("extension-done").h(30.0).on_press(|s: &mut WinState| s.extension = None)));
    let sheet = col().key("extension-dialog").w(640.0).padding(22.0).radius(8.0)
        .fill(ui.bg_secondary).border(1.0, ui.border_subtle).hit()
        .shadow(12.0, 40.0, Color::BLACK.alpha(0.5))
        .role("dialog").label("Chrome extension")
        .modal(true, |s: &mut WinState| s.extension = None)
        .child(body);
    el().key("extension-backdrop").pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0)).center()
        .fill(Color::BLACK.alpha(0.55)).no_window_drag()
        .child(sheet)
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
