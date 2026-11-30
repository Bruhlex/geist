//! The Compose tab: a workbench for requests the proxy makes itself.
//!
//! - [`draft`]: a request being built, as plain data; from a recorded exchange and to the
//!   request the proxy is asked to send.
//! - [`curl`]: cURL commands in and out.
//! - [`store`]: the saved requests, the history and the open drafts, as files.
//! - this file: what the tab holds while the window is open ([`Compose`]): the open drafts
//!   with their text fields ([`OpenDraft`]) and what was last answered ([`Answer`]).
//! - [`view`]: how it is drawn.
//!
//! Sending is the window's ([`crate::window::WinState::send_draft`]): it asks the proxy as
//! the command line does, over the control socket, from a worker thread.
//!
//! **The draft and its fields.** A draft is edited through text fields, and the draft is
//! what is sent. After every keystroke [`OpenDraft::absorb`] takes what the fields say into
//! the draft, lets the draft keep its URL and its parameters in step, and writes back into
//! the other fields what thereby changed.

pub mod curl;
pub mod draft;
#[cfg(test)]
pub(crate) mod live_tests;
pub mod store;
#[cfg(test)]
mod tests;
pub mod view;

use std::path::{Path, PathBuf};

use rune::{PointerPress, TextEdit};

use crate::detail::{Pane, Waker};
use crate::window::Tab;
use draft::{Body, Draft, Field, Identity, form_decode, form_encode};
use store::{History, Open, Saved};

/// The parts of the editor under the URL line.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Section {
    #[default]
    Params,
    Headers,
    Body,
    Identity,
}

/// What the body switch offers. `Binary` is a recorded body that is not text: it can be
/// kept or replaced, not edited.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BodyKind {
    None,
    Text,
    Json,
    Form,
    File,
    Binary,
}

impl BodyKind {
    pub fn title(self) -> &'static str {
        match self {
            BodyKind::None => "None",
            BodyKind::Text => "Text",
            BodyKind::Json => "JSON",
            BodyKind::Form => "Form",
            BodyKind::File => "File",
            BodyKind::Binary => "Binary",
        }
    }

    /// The content type a body of this kind usually has.
    fn content_type(self) -> Option<&'static str> {
        match self {
            BodyKind::Text => Some("text/plain"),
            BodyKind::Json => Some("application/json"),
            BodyKind::Form => Some("application/x-www-form-urlencoded"),
            BodyKind::None | BodyKind::File | BodyKind::Binary => None,
        }
    }
}

/// The lists of a draft that are edited as rows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum List {
    Params,
    Headers,
    Form,
}

/// A text field of the tab, for the handlers that have to find it again in the state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    Name,
    Url,
    /// A row's name (`false`) or value (`true`).
    Row(List, usize, bool),
    Body,
    File,
    Mirror,
    Profile,
    Method,
    Search,
    Rename,
}

/// The two fields of a row.
#[derive(Default)]
pub struct RowEdit {
    pub name: TextEdit,
    pub value: TextEdit,
}

/// The text fields a draft is edited through.
#[derive(Default)]
pub struct Edits {
    pub name: TextEdit,
    pub url: TextEdit,
    pub params: Vec<RowEdit>,
    pub headers: Vec<RowEdit>,
    pub form: Vec<RowEdit>,
    pub body: TextEdit,
    pub file: TextEdit,
    pub mirror: TextEdit,
    pub profile: TextEdit,
    /// A method that is none of the usual ones.
    pub method: TextEdit,
}

/// Sets a field to `text` when it says something else; a field that agrees is left alone,
/// caret and all.
fn set(edit: &mut TextEdit, text: &str) {
    if edit.text != text {
        edit.replace_text(text);
    }
}

pub(crate) fn set_rows(edits: &mut Vec<RowEdit>, fields: &[Field]) {
    edits.truncate(fields.len());
    edits.resize_with(fields.len(), RowEdit::default);
    for (edit, field) in edits.iter_mut().zip(fields) {
        set(&mut edit.name, &field.name);
        set(&mut edit.value, &field.value);
    }
}

pub(crate) fn rows_of(edits: &[RowEdit], fields: &[Field]) -> Vec<Field> {
    edits.iter().zip(fields).map(|(edit, field)| Field { on: field.on, name: edit.name.text.clone(), value: edit.value.text.clone() }).collect()
}

/// Where the answer to a draft's last sending is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerState {
    /// The proxy has been asked and has not said yet.
    Sending,
    /// The proxy has begun this exchange of [`Answer::session`]; its record says the rest.
    Begun(u64),
    /// Nothing was sent, and why: the proxy's own words where it was the proxy that refused.
    Refused(String),
    /// Chrome made the request and the proxy never saw it (Chrome is not being sent
    /// through the proxy): there is no exchange to follow, only what the extension
    /// reported of the answer.
    Direct(Box<DirectAnswer>),
}

/// An answer as the Chrome extension reported it: what `fetch` lets an extension see.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DirectAnswer {
    pub status: u16,
    pub status_text: String,
    /// Where the answer came from in the end, after redirects.
    pub url: String,
    /// As `fetch` hands them over: names in lower case, one line a name, no `Set-Cookie`.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The body was longer than the extension reports back.
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub state: AnswerState,
    /// The session the exchange is in.
    pub session: PathBuf,
    /// What the person should know about how it was sent (an identity that could not be
    /// what the draft asked for).
    pub said: Option<String>,
}

/// One draft that is open in the tab.
pub struct OpenDraft {
    pub draft: Draft,
    pub edits: Edits,
    pub section: Section,
    /// The body is shown as JSON rather than as text.
    pub json: bool,
    /// The draft as it is in the saved requests, when it is: what "unsaved changes" is
    /// measured against.
    pub saved: Option<Draft>,
    pub answer: Option<Answer>,
    pub answer_tab: Tab,
    /// The answer pane's own viewer state.
    pub pane: Pane,
}

impl OpenDraft {
    pub fn new(draft: Draft, waker: Option<Waker>) -> OpenDraft {
        let json = draft.header("content-type").is_some_and(|h| h.value.to_ascii_lowercase().contains("json"))
            || matches!(&draft.body, Body::Text(text) if text.trim_start().starts_with(['{', '[']) && draft.header("content-type").is_none());
        let mut open = OpenDraft {
            draft,
            edits: Edits::default(),
            section: Section::default(),
            json,
            saved: None,
            answer: None,
            answer_tab: Tab::Response,
            pane: Pane::with_waker(waker),
        };
        // The answer's body before its head; where it has none, the pane falls back.
        open.pane.view.response = crate::viewers::Viewer::Json;
        open.section = if open.draft.params.is_empty() && !open.draft.headers.is_empty() { Section::Headers } else { Section::Params };
        open.refresh();
        open
    }

    /// Writes the draft into the fields, where they say something else.
    pub fn refresh(&mut self) {
        let (d, e) = (&self.draft, &mut self.edits);
        set(&mut e.name, &d.name);
        set(&mut e.url, &d.url);
        set_rows(&mut e.params, &d.params);
        set_rows(&mut e.headers, &d.headers);
        match &d.body {
            Body::Text(text) => set(&mut e.body, text),
            Body::Form(fields) => set_rows(&mut e.form, fields),
            Body::File(path) => set(&mut e.file, &path.to_string_lossy()),
            Body::None | Body::Bytes(_) => {}
        }
        match &d.identity {
            Identity::MirrorOf(conn) if e.mirror.text.trim().parse() != Ok(*conn) => set(&mut e.mirror, &conn.to_string()),
            Identity::Profile(name) if e.profile.text.trim() != name => set(&mut e.profile, name),
            _ => {}
        }
    }

    /// Takes what the fields say into the draft. The URL and the parameters are kept in
    /// step: whichever of them was typed into decides the other.
    pub fn absorb(&mut self) {
        let (d, e) = (&mut self.draft, &self.edits);
        d.name = e.name.text.clone();
        if e.url.text != d.url {
            d.set_url(&e.url.text);
        } else {
            let params = rows_of(&e.params, &d.params);
            if params != d.params {
                d.set_params(params);
            }
        }
        let headers = rows_of(&e.headers, &d.headers);
        // A length the person types is theirs from then on.
        if headers.iter().zip(&d.headers).any(|(new, old)| new.name.eq_ignore_ascii_case("content-length") && (new.value != old.value || new.name != old.name)) {
            d.content_length_typed = true;
        }
        d.headers = headers;
        match &mut d.body {
            Body::Text(text) => *text = e.body.text.clone(),
            Body::Form(fields) => *fields = rows_of(&e.form, fields),
            Body::File(path) => *path = PathBuf::from(e.file.text.trim()),
            Body::None | Body::Bytes(_) => {}
        }
        match &mut d.identity {
            Identity::MirrorOf(conn) => *conn = e.mirror.text.trim().parse().unwrap_or(*conn),
            Identity::Profile(name) => *name = e.profile.text.trim().to_string(),
            Identity::AsRecorded | Identity::Plain | Identity::Chrome => {}
        }
        self.refresh();
    }

    /// There is something here that the saved requests do not have.
    pub fn unsaved(&self) -> bool {
        self.saved.as_ref() != Some(&self.draft)
    }

    fn list(&mut self, list: List) -> Vec<Field> {
        match (list, &self.draft.body) {
            (List::Params, _) => self.draft.params.clone(),
            (List::Headers, _) => self.draft.headers.clone(),
            (List::Form, Body::Form(fields)) => fields.clone(),
            (List::Form, _) => Vec::new(),
        }
    }

    /// Changes the rows of one list and everything that follows from them.
    pub fn edit_rows(&mut self, list: List, change: impl FnOnce(&mut Vec<Field>)) {
        let mut fields = self.list(list);
        change(&mut fields);
        match list {
            List::Params => self.draft.set_params(fields),
            List::Headers => self.draft.headers = fields,
            List::Form => self.draft.body = Body::Form(fields),
        }
        self.refresh();
    }

    pub fn add_row(&mut self, list: List) {
        self.edit_rows(list, |fields| fields.push(Field::new("", "")));
    }

    pub fn remove_row(&mut self, list: List, at: usize) {
        self.edit_rows(list, |fields| {
            if at < fields.len() {
                fields.remove(at);
            }
        });
    }

    /// Moves a row one place up (`-1`) or down (`1`): the order is what is sent.
    pub fn move_row(&mut self, list: List, at: usize, by: isize) {
        self.edit_rows(list, |fields| {
            if let Some(to) = at.checked_add_signed(by).filter(|to| *to < fields.len() && at < fields.len()) {
                fields.swap(at, to);
            }
        });
    }

    pub fn toggle_row(&mut self, list: List, at: usize) {
        self.edit_rows(list, |fields| {
            if let Some(field) = fields.get_mut(at) {
                field.on = !field.on;
            }
        });
    }

    pub fn body_kind(&self) -> BodyKind {
        match &self.draft.body {
            Body::None => BodyKind::None,
            Body::Text(_) if self.json => BodyKind::Json,
            Body::Text(_) => BodyKind::Text,
            Body::Form(_) => BodyKind::Form,
            Body::File(_) => BodyKind::File,
            Body::Bytes(_) => BodyKind::Binary,
        }
    }

    /// Switches the body to another kind, taking along what can be taken: a form's fields
    /// become its text and the other way round. A `Content-Type` line follows where there
    /// is none yet or where it is one this switch set; any other is the person's own.
    pub fn set_body_kind(&mut self, kind: BodyKind) {
        let text = match &self.draft.body {
            Body::Form(fields) => form_encode(fields),
            Body::Bytes(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Body::Text(_) | Body::None | Body::File(_) => self.edits.body.text.clone(),
        };
        self.draft.body = match kind {
            BodyKind::None => Body::None,
            BodyKind::Text | BodyKind::Json => Body::Text(text),
            BodyKind::Form => match &self.draft.body {
                Body::Form(fields) => Body::Form(fields.clone()),
                Body::Text(text) if !text.trim().is_empty() => Body::Form(form_decode(text)),
                _ if !self.edits.form.is_empty() => Body::Form(self.edits.form.iter().map(|row| Field::new(row.name.text.clone(), row.value.text.clone())).collect()),
                _ => Body::Form(vec![Field::new("", "")]),
            },
            BodyKind::File => Body::File(PathBuf::from(self.edits.file.text.trim())),
            BodyKind::Binary => return,
        };
        self.json = kind == BodyKind::Json;
        if let Some(content_type) = kind.content_type() {
            const SET_HERE: [&str; 3] = ["text/plain", "application/json", "application/x-www-form-urlencoded"];
            match self.draft.headers.iter_mut().find(|h| h.name.eq_ignore_ascii_case("content-type")) {
                Some(line) if SET_HERE.contains(&line.value.trim()) => line.value = content_type.into(),
                Some(_) => {}
                None => self.draft.headers.push(Field::new("Content-Type", content_type)),
            }
        }
        self.refresh();
    }

    /// Indents the body as JSON. `Err` says why it is not JSON; the text is then untouched.
    pub fn format_json(&mut self) -> Result<(), String> {
        let Body::Text(text) = &self.draft.body else { return Err("the body is not text".into()) };
        // Checked without being read into values, and indented by moving white space only:
        // a number too long for this program, or a name said twice, is sent as it was typed.
        serde_json::from_str::<serde::de::IgnoredAny>(text).map_err(|e| format!("the body is not JSON: {e}"))?;
        let indented = geist_core::render::indent_json(text.as_bytes()).ok_or("the body is not JSON")?;
        self.draft.body = Body::Text(indented);
        self.refresh();
        Ok(())
    }

    /// The draft as a cURL command. A body that is not text is read by the command from a
    /// file: the recorded body the draft was made from, while that still holds these bytes.
    pub fn curl(&self) -> curl::Rendered {
        let recorded = match (&self.draft.body, &self.draft.from_session, self.draft.from_seq) {
            (Body::Bytes(bytes), Some(session), Some(seq)) => geist_core::session::Session::open(session)
                .ok()
                .map(|reader| reader.request_body_path(seq))
                .filter(|file| crate::actions::recorded_body(file).is_ok_and(|there| there == *bytes)),
            _ => None,
        };
        curl::render_noted(&self.draft, recorded.as_deref())
    }

    pub fn set_identity(&mut self, identity: Identity) {
        self.draft.identity = match identity {
            Identity::MirrorOf(conn) if conn == 0 => Identity::MirrorOf(self.edits.mirror.text.trim().parse().unwrap_or(1)),
            Identity::Profile(name) if name.is_empty() => Identity::Profile(match self.edits.profile.text.trim() {
                "" => "chrome_149".into(),
                typed => typed.into(),
            }),
            other => other,
        };
        self.refresh();
    }
}

/// What a row of the left column is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    Folder(usize),
    Saved(u64),
}

/// A small list that is open over the tab.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Popup {
    Method,
    /// The menu of a saved request or a folder: where the pointer was, or under its line.
    Item(Target, Option<PointerPress>),
}

/// How many closed drafts are kept to be reopened.
pub const CLOSED_KEPT: usize = 10;

/// What the Compose tab holds.
pub struct Compose {
    /// Where its files are kept. `None`: nothing is read and nothing is written (a scene, a
    /// test that does not say otherwise).
    pub dir: Option<PathBuf>,
    pub saved: Saved,
    pub history: History,
    pub open: Vec<OpenDraft>,
    pub active: usize,
    /// The drafts that were closed last, the last one at the end: closing a tab loses
    /// nothing that "Reopen closed draft" does not bring back.
    pub closed: Vec<Draft>,
    pub search: TextEdit,
    pub popup: Option<Popup>,
    /// The saved request or folder whose name is being typed.
    pub renaming: Option<(Target, TextEdit)>,
    /// The folders that are folded away, by their place.
    pub folded: Vec<usize>,
    /// The last thing to be said under the editor: what was done, or what went wrong.
    pub notice: String,
    /// A cURL command the clipboard held when it was pasted into the empty URL field: it
    /// is offered, not taken.
    pub paste_offer: Option<String>,
    /// Wait for the answer pane's pages however long they take (a scene).
    pub patient: bool,
    waker: Option<Waker>,
    /// What this window last read or wrote of each of its three files: what it has that
    /// differs from that is what it changed, and is what it writes ([`store`]).
    base_saved: Saved,
    known_sent: std::collections::HashSet<store::SentKey>,
    base_open: Vec<Draft>,
    /// The files that could not be read when the window opened, each with the reason:
    /// nothing is written to them from here.
    untouchable: Vec<(&'static str, String)>,
    /// The open drafts have changed since they were last written.
    unwritten: bool,
    written_at: f64,
    /// What handlers are given when the field or pane they ask for is gone.
    pub scratch: TextEdit,
    pub spare: Pane,
}

impl Default for Compose {
    fn default() -> Self {
        Compose {
            dir: None,
            saved: Saved::default(),
            history: History::default(),
            open: Vec::new(),
            active: 0,
            closed: Vec::new(),
            search: TextEdit::new(""),
            popup: None,
            renaming: None,
            folded: Vec::new(),
            notice: String::new(),
            paste_offer: None,
            patient: false,
            waker: None,
            base_saved: Saved::default(),
            known_sent: std::collections::HashSet::new(),
            base_open: Vec::new(),
            untouchable: Vec::new(),
            unwritten: false,
            written_at: 0.0,
            scratch: TextEdit::new(""),
            spare: Pane::default(),
        }
    }
}

/// Seconds since 1970.
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

impl Compose {
    /// What is kept in `dir`: the saved requests, the history, and the drafts that were
    /// open. A file that could not be read is said in the notice.
    pub fn load(dir: &Path, waker: Option<Waker>) -> Compose {
        let (saved, history, open) = (Saved::read(dir), History::read(dir), Open::read(dir));
        let mut compose = Compose::default();
        for (name, unreadable, said) in [(store::SAVED_FILE, saved.unreadable, &saved.said), (store::HISTORY_FILE, history.unreadable, &history.said), (store::OPEN_FILE, open.unreadable, &open.said)] {
            if unreadable {
                compose.untouchable.push((name, said.clone().unwrap_or_default()));
            }
        }
        let (said_saved, said_history, said_open) = (saved.said, history.said, open.said);
        let (saved, history, open) = (saved.value, history.value, open.value);
        (compose.base_saved, compose.known_sent, compose.base_open) = (saved.clone(), history.keys(), open.drafts.clone());
        (compose.dir, compose.saved, compose.history, compose.waker) = (Some(dir.to_path_buf()), saved, history, waker);
        for draft in open.drafts {
            let saved = compose.saved.get(draft.id).cloned();
            let mut opened = OpenDraft::new(draft, compose.waker.clone());
            opened.saved = saved;
            compose.open.push(opened);
        }
        compose.active = open.active.min(compose.open.len().saturating_sub(1));
        compose.notice = [said_saved, said_history, said_open].into_iter().flatten().collect::<Vec<_>>().join(" ");
        compose
    }

    pub fn set_waker(&mut self, waker: Waker) {
        for open in &mut self.open {
            open.pane.set_waker(waker.clone());
        }
        self.waker = Some(waker);
    }

    pub fn current(&self) -> Option<&OpenDraft> {
        self.open.get(self.active)
    }

    pub fn current_mut(&mut self) -> Option<&mut OpenDraft> {
        self.open.get_mut(self.active)
    }

    pub fn by_id(&mut self, id: u64) -> Option<&mut OpenDraft> {
        self.open.iter_mut().find(|open| open.draft.id == id)
    }

    /// The open drafts have changed: they are written before long ([`Compose::flush`]).
    pub fn touch(&mut self) {
        self.unwritten = true;
    }

    /// A number for a new draft that no other draft has, in this window or in another:
    /// two windows make drafts at the same time and keep them in the same files, where a
    /// draft is told by its number. Drawn at random from 2^53 (what JSON keeps exactly).
    fn fresh_id(&mut self) -> u64 {
        use std::hash::{BuildHasher, Hasher};
        loop {
            let id = std::collections::hash_map::RandomState::new().build_hasher().finish() >> 11;
            let taken = id == 0 || self.saved.get(id).is_some() || self.open.iter().any(|open| open.draft.id == id) || self.closed.iter().any(|draft| draft.id == id);
            if !taken {
                return id;
            }
        }
    }

    /// Opens `draft` in a tab of its own and brings it to the front.
    fn add(&mut self, draft: Draft) -> &mut OpenDraft {
        let mut open = OpenDraft::new(draft, self.waker.clone());
        open.pane.patient = self.patient;
        self.open.push(open);
        self.active = self.open.len() - 1;
        self.paste_offer = None;
        self.touch();
        &mut self.open[self.active]
    }

    /// A new, empty draft.
    pub fn new_draft(&mut self) -> &mut OpenDraft {
        let id = self.fresh_id();
        self.add(Draft::new(id))
    }

    /// A draft that came from somewhere (a recorded exchange, a cURL command): it gets a
    /// number of its own.
    pub fn open_draft(&mut self, mut draft: Draft) -> &mut OpenDraft {
        draft.id = self.fresh_id();
        self.add(draft)
    }

    /// The saved request `id`, in its tab: the one it is open in already, or a new one.
    pub fn open_saved(&mut self, id: u64) {
        if let Some(at) = self.open.iter().position(|open| open.draft.id == id) {
            self.active = at;
        } else if let Some(saved) = self.saved.get(id).cloned() {
            let open = self.add(saved.clone());
            open.saved = Some(saved);
        }
    }

    /// A request out of the history, as a new draft that shows the answer it got then.
    pub fn open_sent(&mut self, at: usize) {
        let Some(sent) = self.history.sent.get(at).cloned() else { return };
        let dropped = sent.body_dropped;
        let open = self.open_draft(sent.draft);
        if sent.session.join("index.jsonl").is_file() {
            open.answer = Some(Answer { state: AnswerState::Begun(sent.seq), session: sent.session, said: None });
        }
        if let Some(bytes) = dropped {
            self.notice = format!("The body of this request ({}) was too large to be kept in the history: the draft has none.", crate::window::size_label(bytes));
        }
    }

    /// Closes the tab at `at`. Its draft is kept, with the last [`CLOSED_KEPT`] that were
    /// closed, to be brought back ([`Compose::reopen_closed`]); when the saved requests do
    /// not have what it holds, that is said. An empty draft nobody typed into is not kept.
    pub fn close(&mut self, at: usize) {
        if at < self.open.len() {
            let gone = self.open.remove(at);
            if self.active > at || self.active >= self.open.len() {
                self.active = self.active.saturating_sub(1);
            }
            if gone.draft != Draft::new(gone.draft.id) {
                if gone.unsaved() {
                    self.notice = format!("Closed \"{}\" with changes that are not saved. Reopen closed draft (⇧⌘T) brings it back.", gone.draft.title());
                }
                self.closed.push(gone.draft);
                if self.closed.len() > CLOSED_KEPT {
                    self.closed.remove(0);
                }
            }
            self.touch();
        }
    }

    /// Brings back the draft that was closed last. False when none is kept.
    pub fn reopen_closed(&mut self) -> bool {
        let Some(draft) = self.closed.pop() else { return false };
        let saved = self.saved.get(draft.id).cloned();
        match self.open.iter().position(|open| open.draft.id == draft.id) {
            // Its request was opened again from the list meanwhile and not changed since:
            // that tab takes what was closed.
            Some(at) if !self.open[at].unsaved() => {
                self.active = at;
                self.open[at].draft = draft;
                self.open[at].refresh();
                self.touch();
            }
            // That tab has changes of its own: what was closed comes back beside it.
            Some(_) => {
                self.open_draft(draft);
            }
            None => self.add(draft).saved = saved,
        }
        self.notice.clear();
        true
    }

    pub fn duplicate(&mut self, id: u64) {
        let Some(mut copy) = self.saved.get(id).cloned().or_else(|| self.by_id(id).map(|open| open.draft.clone())) else { return };
        copy.name = format!("{} copy", copy.title());
        let folder = self.saved.find(id).map(|(folder, _)| folder);
        copy.id = self.fresh_id();
        if let Some(folder) = folder {
            self.saved.put(copy, folder);
            self.write_saved();
        } else {
            self.add(copy);
        }
    }

    /// Saves the draft in front: over its saved copy, or as a new request in `folder`.
    pub fn save_current(&mut self, folder: usize) {
        let Some(open) = self.open.get_mut(self.active) else { return };
        if open.draft.name.trim().is_empty() {
            open.draft.name = open.draft.title();
            open.refresh();
        }
        let draft = open.draft.clone();
        open.saved = Some(draft.clone());
        self.notice = format!("Saved \"{}\".", draft.name);
        self.saved.put(draft, folder);
        self.write_saved();
        self.touch();
    }

    pub fn delete(&mut self, target: Target) {
        match target {
            Target::Saved(id) => {
                self.saved.remove(id);
                if let Some(open) = self.by_id(id) {
                    open.saved = None;
                }
            }
            Target::Folder(at) if at < self.saved.folders.len() => {
                let gone = self.saved.folders.remove(at);
                for draft in gone.drafts {
                    if let Some(open) = self.by_id(draft.id) {
                        open.saved = None;
                    }
                }
                self.folded.clear();
            }
            Target::Folder(_) => {}
        }
        self.write_saved();
    }

    pub fn add_folder(&mut self) {
        self.saved.folders.push(store::Folder { name: "New folder".into(), drafts: Vec::new() });
        let at = self.saved.folders.len() - 1;
        self.renaming = Some((Target::Folder(at), TextEdit::new("New folder")));
        self.write_saved();
    }

    pub fn start_rename(&mut self, target: Target) {
        let name = match target {
            Target::Folder(at) => self.saved.folders.get(at).map(|folder| folder.name.clone()),
            Target::Saved(id) => self.saved.get(id).map(Draft::title),
        };
        self.renaming = name.map(|name| (target, TextEdit::new(name)));
    }

    /// Takes the name that was typed.
    pub fn finish_rename(&mut self) {
        let Some((target, edit)) = self.renaming.take() else { return };
        let name = edit.text.trim().to_string();
        if name.is_empty() {
            return;
        }
        match target {
            Target::Folder(at) => {
                if let Some(folder) = self.saved.folders.get_mut(at) {
                    folder.name = name;
                }
            }
            Target::Saved(id) => {
                if let Some((folder, at)) = self.saved.find(id) {
                    self.saved.folders[folder].drafts[at].name = name.clone();
                }
                // The tab it is open in is the same request.
                if let Some(open) = self.by_id(id) {
                    open.draft.name = name.clone();
                    if let Some(saved) = &mut open.saved {
                        saved.name = name;
                    }
                    open.refresh();
                }
            }
        }
        self.write_saved();
    }

    /// A draft out of a cURL command; `Err` says why the command could not be read.
    pub fn paste_curl(&mut self, command: &str) -> Result<(), String> {
        let draft = curl::parse(command)?;
        // Into the tab in front when nothing has been made of it yet.
        match self.current().map(|open| open.draft == Draft::new(open.draft.id)) {
            Some(true) => {
                let open = &mut self.open[self.active];
                *open = OpenDraft::new(Draft { id: open.draft.id, ..draft }, self.waker.clone());
                open.pane.patient = self.patient;
            }
            _ => {
                self.open_draft(draft);
            }
        }
        self.paste_offer = None;
        self.notice = "Made from the cURL command on the clipboard.".into();
        self.touch();
        Ok(())
    }

    /// A paste into the URL field. A cURL command pasted into the empty field is not put
    /// there: it is offered as what it is, and the person says which they meant. True when
    /// the paste was taken that way.
    pub fn offer_curl(&mut self, pasted: &str) -> bool {
        let empty = self.current().is_some_and(|open| open.draft.url.trim().is_empty());
        if empty && pasted.trim_start().starts_with("curl ") {
            self.paste_offer = Some(pasted.to_string());
            return true;
        }
        false
    }

    /// Why `name` is not written from this window, when it is not.
    fn refused(&self, name: &str) -> Option<String> {
        self.untouchable.iter().find(|(file, _)| *file == name).map(|(_, why)| format!("{name} was not written: {why}"))
    }

    /// Takes what came of writing one of the three files: an error, or something that
    /// was said about the file as it was found, goes into the notice.
    fn written(&mut self, what: &str, result: std::io::Result<Option<String>>) {
        match (result, &self.dir) {
            (Ok(Some(said)), _) => self.notice = said,
            (Ok(None), _) => {}
            (Err(e), Some(dir)) => self.notice = format!("{what} could not be written to {}: {e}", dir.display()),
            (Err(e), None) => self.notice = format!("{what} could not be written: {e}"),
        }
    }

    /// Writes the saved requests: what was changed here goes into the file as it is now,
    /// and what another window has saved meanwhile is shown here from then on.
    pub fn write_saved(&mut self) {
        let Some(dir) = self.dir.clone() else { return };
        if let Some(why) = self.refused(store::SAVED_FILE) {
            self.notice = why;
            return;
        }
        let result = self.saved.sync(&mut self.base_saved, &dir);
        if result.is_ok() {
            // A tab's request may have been changed or removed by another window: what
            // "unsaved changes" is measured against is what is saved now.
            for open in self.open.iter_mut().filter(|open| open.saved.is_some()) {
                open.saved = self.saved.get(open.draft.id).cloned();
            }
        }
        self.written("The saved requests", result);
    }

    pub fn write_history(&mut self) {
        let Some(dir) = self.dir.clone() else { return };
        if let Some(why) = self.refused(store::HISTORY_FILE) {
            self.notice = why;
            return;
        }
        let result = self.history.sync(&mut self.known_sent, &dir);
        self.written("The history", result);
    }

    /// Writes the open drafts when they have changed and `clock` says a second has passed
    /// since they were last written (`None`: now, whatever the clock says).
    pub fn flush(&mut self, clock: Option<f64>) {
        if !self.unwritten || clock.is_some_and(|clock| clock - self.written_at < 1.0) {
            return;
        }
        self.unwritten = false;
        self.written_at = clock.unwrap_or(self.written_at);
        let Some(dir) = self.dir.clone() else { return };
        if let Some(why) = self.refused(store::OPEN_FILE) {
            self.notice = why;
            return;
        }
        let open = Open { drafts: self.open.iter().map(|open| open.draft.clone()).collect(), active: self.active };
        let result = open.sync(&mut self.base_open, &dir);
        self.written("The open drafts", result);
    }

    /// The field a handler asked for; a scratch field when it is gone.
    pub fn edit(&mut self, slot: Slot) -> &mut TextEdit {
        let active = self.active;
        match slot {
            Slot::Search => return &mut self.search,
            Slot::Rename => return self.renaming.as_mut().map_or(&mut self.scratch, |(_, edit)| edit),
            _ => {}
        }
        let Some(open) = self.open.get_mut(active) else { return &mut self.scratch };
        let e = &mut open.edits;
        fn row(rows: &mut [RowEdit], at: usize, value: bool) -> Option<&mut TextEdit> {
            rows.get_mut(at).map(|row| if value { &mut row.value } else { &mut row.name })
        }
        let found = match slot {
            Slot::Name => Some(&mut e.name),
            Slot::Url => Some(&mut e.url),
            Slot::Row(List::Params, at, value) => row(&mut e.params, at, value),
            Slot::Row(List::Headers, at, value) => row(&mut e.headers, at, value),
            Slot::Row(List::Form, at, value) => row(&mut e.form, at, value),
            Slot::Body => Some(&mut e.body),
            Slot::File => Some(&mut e.file),
            Slot::Mirror => Some(&mut e.mirror),
            Slot::Profile => Some(&mut e.profile),
            Slot::Method => Some(&mut e.method),
            Slot::Search | Slot::Rename => None,
        };
        match found {
            Some(edit) => edit,
            None => &mut self.scratch,
        }
    }
}

impl Drop for Compose {
    /// What was typed last is not lost with the window.
    fn drop(&mut self) {
        self.flush(None);
    }
}
