//! Menu, "Export HAR…" and "Open HAR…": the session shown (all of it, the selection, or what
//! the filter shows) written out as HAR 1.2 by the core ([`geist_core::har::export`], what
//! `geist export har` writes), and a HAR file read in as a session of its own, which the
//! window then shows as it shows any session directory: read-only.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use rune::{Cursor, El, FileDialogOptions, FileDialogResult, Tx, col, row, text};

use crate::actions::Done;
use crate::model::{Filter, View};
use crate::parts;
use crate::theme::{self, SetIn, Ui, tool_button};
use crate::window::WinState;
use geist_core::session;

/// What "Export HAR…" writes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum HarScope {
    /// Every exchange of the session the list holds.
    Session,
    /// The exchanges that are selected.
    Selection,
    /// What the filter lets the list show.
    Shown,
}

impl HarScope {
    pub const ALL: [HarScope; 3] = [HarScope::Session, HarScope::Selection, HarScope::Shown];

    pub fn title(self) -> &'static str {
        match self {
            HarScope::Session => "The whole session",
            HarScope::Selection => "The selection",
            HarScope::Shown => "What the filter shows",
        }
    }
}

/// The sheet of "Export HAR…": what there is to choose from, how many exchanges each is,
/// and what is chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarExport {
    pub choices: Vec<(HarScope, usize)>,
    pub scope: HarScope,
}

/// Writes the HAR of `seqs` of the session in `dir` to `path`, or says why not: written
/// beside it, the user's alone, and moved into its place when whole; a file that was there
/// is left as it was when the export fails ([`geist_core::har::export_file`]).
fn write_har(dir: &Path, seqs: &[u64], path: &Path) -> Result<usize, String> {
    let reader = session::Session::open(dir).map_err(|e| e.to_string())?;
    geist_core::har::export_file(&reader, Some(seqs), path).map_err(|e| {
        let said = e.to_string();
        if said.starts_with(&path.display().to_string()) { said } else { format!("{}: {said}", path.display()) }
    })
}

/// A directory for a session read from a HAR, under `base`: named by the time, as recorded
/// sessions are, and never one that is there already.
fn new_import_dir(base: &Path, file: &Path) -> PathBuf {
    let stamp = session::new_session_dir().file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let stem: String = file.file_stem().map(|stem| stem.to_string_lossy().chars().filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.')).take(40).collect()).unwrap_or_default();
    let name = if stem.is_empty() { format!("{stamp}-imported") } else { format!("{stamp}-imported-{stem}") };
    let mut dir = base.join(&name);
    let mut n = 2;
    while dir.exists() {
        dir = base.join(format!("{name}-{n}"));
        n += 1;
    }
    dir
}

impl WinState {
    /// The exchanges `scope` is, in the order they were recorded. A tunnel is none: a HAR
    /// has no place for it.
    pub fn har_seqs(&self, scope: HarScope) -> Vec<u64> {
        let seqs: Vec<u64> = match scope {
            HarScope::Session => self.model.rows(View::Sequence, &Filter::default()).iter().filter_map(|row| if let crate::model::Row::Entry { seq, .. } = row { Some(*seq) } else { None }).collect(),
            HarScope::Selection => self.selection(),
            HarScope::Shown => self.model.rows(View::Sequence, &Filter::parse(&self.filter.text)).iter().filter_map(|row| if let crate::model::Row::Entry { seq, .. } = row { Some(*seq) } else { None }).collect(),
        };
        seqs.into_iter().filter(|seq| self.model.entry(*seq).is_some_and(|entry| entry.proto != "tunnel")).collect()
    }

    /// Menu, "Export HAR…": the sheet, on the selection when there is one, else on what the
    /// filter shows.
    pub fn ask_export_har(&mut self) {
        self.menu = false;
        let choices: Vec<(HarScope, usize)> = HarScope::ALL.iter().map(|scope| (*scope, self.har_seqs(*scope).len())).collect();
        let count = |scope: HarScope| choices.iter().find(|(have, _)| *have == scope).map_or(0, |(_, n)| *n);
        let scope = if count(HarScope::Selection) > 1 { HarScope::Selection } else if self.filter.text.trim().is_empty() { HarScope::Session } else { HarScope::Shown };
        self.har_export = Some(crate::har_ui::HarExport { choices, scope });
    }

    /// Writes the HAR of `scope` to `path`, on a worker; the status line says how it went.
    pub fn export_har(&mut self, scope: HarScope, path: PathBuf) {
        self.har_export = None;
        let seqs = self.har_seqs(scope);
        if seqs.is_empty() {
            self.status.error = format!("{} holds no exchange: there is nothing to write", scope.title().to_lowercase());
            return;
        }
        if self.har_busy {
            self.status.error = "a HAR is being written or read already: try again once it is done".into();
            return;
        }
        self.har_busy = true;
        let dir = self.model.dir().to_path_buf();
        let shown = path.display().to_string();
        self.jobs.run(
            move || {
                let result = write_har(&dir, &seqs, &path).map(|n| (n, path));
                Done::HarExported { result }
            },
            move |why| Done::HarExported { result: Err(format!("{shown}: {why}")) },
        );
    }

    /// Menu, "Open HAR…": the file read into a new session directory (beside the recorded
    /// ones), on a worker, and that session shown.
    pub fn open_har(&mut self, file: PathBuf) {
        if self.har_busy {
            self.status.error = "a HAR is being written or read already: try again once it is done".into();
            return;
        }
        self.har_busy = true;
        let base = self.imports_dir.clone().unwrap_or_else(session::default_sessions_dir);
        let again = file.clone();
        self.jobs.run(
            move || {
                let dir = new_import_dir(&base, &file);
                let result = geist_core::har::import(&file, &dir, &geist_core::har::ImportLimits::default())
                    .map(|imported| (imported.dir, imported.entries, imported.skipped))
                    .map_err(|e| format!("{} could not be opened: {e}", file.display()));
                Done::HarOpened { file, result }
            },
            move |why| {
                let result = Err(format!("{} could not be opened: {why}", again.display()));
                Done::HarOpened { file: again, result }
            },
        );
    }

    pub(crate) fn har_exported(&mut self, result: Result<(usize, PathBuf), String>) {
        self.har_busy = false;
        match result {
            Ok((n, path)) => {
                self.status.error.clear();
                self.status.notice = format!("{n} exchange{} written to {} as HAR.", if n == 1 { "" } else { "s" }, path.display());
            }
            Err(why) => self.status.error = format!("the HAR was not written: {why}"),
        }
    }

    pub(crate) fn har_opened(&mut self, file: &Path, result: Result<(PathBuf, usize, Vec<String>), String>) {
        self.har_busy = false;
        match result {
            Ok((dir, n, skipped)) => {
                self.open_session(&dir);
                if self.status.error.is_empty() {
                    let name = file.file_name().map_or_else(|| file.display().to_string(), |name| name.to_string_lossy().into_owned());
                    let skipped = match skipped.len() {
                        0 => String::new(),
                        n => format!(" {n} entr{} could not be read.", if n == 1 { "y" } else { "ies" }),
                    };
                    self.status.notice = format!("{n} exchanges from {name}, read into a session of their own ({}): read-only.{skipped}", dir.display());
                }
            }
            Err(why) => self.status.error = why,
        }
    }
}

/// The sheet of "Export HAR…", over the dimmed window.
pub fn export_sheet(s: &WinState, ui: &Rc<Ui>, sheet: &HarExport) -> El {
    let mut choices = col().w_full().gap(4.0);
    for (scope, count) in &sheet.choices {
        let (scope, count) = (*scope, *count);
        let chosen = sheet.scope == scope;
        let mut line = row().key(format!("har-scope-{scope:?}")).w_full().h(32.0).px(10.0).gap(10.0).center_y().radius(theme::R_M)
            .fill(if chosen { ui.selected() } else { rune::Color::TRANSPARENT })
            .role("radio").checked(chosen).label(scope.title())
            .child(parts::checkbox(ui, chosen))
            .child(text(scope.title()).set_in(theme::body()).color(if count > 0 { ui.text_primary } else { ui.text_faint }).grow(1.0))
            .child(text(format!("{count} exchange{}", if count == 1 { "" } else { "s" })).set_in(theme::small()).color(ui.text_muted));
        if count > 0 {
            line = line.hover(theme::ink().alpha(0.05)).cursor(Cursor::Pointer).on_press(move |s: &mut WinState| {
                if let Some(sheet) = s.har_export.as_mut() {
                    sheet.scope = scope;
                }
            });
        } else {
            line = line.disabled(true);
        }
        choices = choices.child(line);
    }
    let session = s.model.dir().file_name().map_or_else(|| "session".to_string(), |name| name.to_string_lossy().into_owned());
    let scope = sheet.scope;
    let able = sheet.choices.iter().any(|(have, count)| *have == scope && *count > 0);
    let mut save = parts::primary(ui, "Save…", "↵").key("har-save").help("Choose where the HAR file goes");
    save = if able {
        save.on_press_tx(move |_: &mut WinState, tx: &mut Tx| {
            let options = FileDialogOptions { title: "Export as HAR".into(), file_name: Some(format!("{session}.har")), ..FileDialogOptions::default() }.filter("HAR", &["har"]);
            tx.save_file(options, move |s: &mut WinState, picked: FileDialogResult, _: &mut Tx| match picked {
                Ok(Some(path)) => s.export_har(scope, path),
                Ok(None) => {}
                Err(e) => s.status.error = format!("the save dialog could not be shown: {e}"),
            });
        })
    } else {
        save.opacity(0.4).disabled(true)
    };
    let body = col().w_full().gap(14.0)
        .child(choices)
        .child(text("HAR 1.2 as browsers write it, bodies included (text, or base64), with what only the proxy knows under _geist. Like the session, the file holds cookies and passwords in clear text. Tunnels are not exchanges and are left out.")
            .set_in(theme::small()).color(ui.text_muted).wrap())
        .child(parts::sheet_foot()
            .child(tool_button(ui, "Cancel", false).key("har-cancel").h(30.0).px(14.0).on_press(|s: &mut WinState| s.har_export = None))
            .child(save));
    let sheet = parts::sheet(ui, "har-dialog", 520.0, "Export HAR", "Which exchanges go into the file.")
        .modal(true, |s: &mut WinState| s.har_export = None)
        .child(body);
    parts::backdrop(ui, "har-backdrop", sheet)
}

/// Menu, "Open HAR…": the system's dialog, then [`WinState::open_har`].
pub fn pick_har(tx: &mut Tx) {
    let options = FileDialogOptions { title: "Open a HAR file".into(), ..FileDialogOptions::default() }.filter("HAR", &["har", "json"]);
    tx.open_file(options, |s: &mut WinState, picked: FileDialogResult, _: &mut Tx| match picked {
        Ok(Some(file)) => s.open_har(file),
        Ok(None) => {}
        Err(e) => s.status.error = format!("the file dialog could not be shown: {e}"),
    });
}
