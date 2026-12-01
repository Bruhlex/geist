//! Exchanges a breakpoint holds: what the proxy says is held, the pane in which one of
//! them is looked at and changed, and what lets it go on.
//!
//! That something is held the window learns from the index (a `breakpoint` line marks the
//! row, see the model); what is held it asks the proxy (`breakpoints list`), on a worker,
//! when such a line arrives and every two seconds while anything is held. The list says
//! how long a body is and carries none: the body of a held exchange is asked for once
//! (`breakpoints body`), when its pane is first opened, and kept with the pane. An exchange is
//! let go as the command line lets it go: `breakpoints resume` with an edit, or with
//! `"edit": null` when nothing was changed, and `breakpoints abort`. An edit the proxy
//! refuses is said in the proxy's words, and the exchange stays held.
//!
//! The head and the body are edited with the fields of the Compose tab's editor (ordered
//! rows with a checkbox, a text body that can be indented as JSON): [`BreakEdit`] keeps
//! them, and [`BreakEdit::edit`] says what of them differs from what is held.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rune::TextEdit;
use serde_json::{Value, json};

use crate::actions::{Done, ask};
use crate::compose::RowEdit;
use crate::compose::draft::Field;
use crate::model::HoldPhase;
use crate::window::WinState;

/// One held exchange, as `breakpoints list` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldItem {
    /// What it is resumed or aborted by.
    pub id: u64,
    /// The exchange's number; `0` when it is not recorded.
    pub seq: u64,
    pub phase: HoldPhase,
    /// When it was held (RFC 3339).
    pub since: String,
    /// The breakpoint that holds it: `breakpoints#0`.
    pub rule: String,
    /// The request the exchange is, at either phase.
    pub method: String,
    pub url: String,
    /// The response's status, at the response.
    pub status: Option<u16>,
    /// The lines of what is held, in order: the request's at the request, the response's
    /// at the response. A value is bytes: not every one is text.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body, when the proxy read it whole and it has been asked for: without its
    /// content coding when `decoded_from` names one. The list gives only its length.
    pub body: Option<Vec<u8>>,
    /// How long the body is, when the proxy read it whole; `None`: there is none.
    pub body_length: Option<u64>,
    /// It was larger than the proxy takes into memory: it goes on as it came.
    pub body_too_large: bool,
    pub decoded_from: Option<String>,
    /// How long after `since` it goes on by itself, when the proxy says.
    pub timeout_ms: Option<u64>,
}

impl HeldItem {
    pub fn from_json(held: &Value) -> Option<HeldItem> {
        let text = |value: &Value| value.as_str().map(str::to_string);
        let phase = HoldPhase::of(held["phase"].as_str()?)?;
        let head = &held["head"];
        let mut headers = Vec::new();
        for pair in head["headers"].as_array()? {
            let value = match (pair[1].as_str(), pair[1]["base64"].as_str()) {
                (Some(text), _) => text.as_bytes().to_vec(),
                (None, Some(encoded)) => BASE64.decode(encoded).ok()?,
                (None, None) => return None,
            };
            headers.push((pair[0].as_str()?.to_string(), value));
        }
        // (A list carries no body, only its length; a body that is there is taken.)
        let body = match &held["body_b64"] {
            Value::String(encoded) => Some(BASE64.decode(encoded).ok()?),
            _ => None,
        };
        let body_length = held["body_length"].as_u64().or_else(|| body.as_ref().map(|body| body.len() as u64));
        Some(HeldItem {
            id: held["id"].as_u64()?,
            seq: held["seq"].as_u64().unwrap_or(0),
            phase,
            since: text(&held["since"]).unwrap_or_default(),
            rule: text(&held["rule"]).unwrap_or_default(),
            method: text(&held["method"]).or_else(|| text(&head["method"])).unwrap_or_default(),
            url: text(&held["url"]).or_else(|| text(&head["url"])).unwrap_or_default(),
            status: head["status"].as_u64().and_then(|status| u16::try_from(status).ok()),
            headers,
            body,
            body_length,
            body_too_large: held["body_too_large"] == true,
            decoded_from: text(&held["body_decoded_from"]),
            timeout_ms: held["timeout_ms"].as_u64(),
        })
    }

    /// What is held, in words: where it stands and who has seen nothing of it yet.
    pub fn standing(&self) -> &'static str {
        match self.phase {
            HoldPhase::Request => "The request is held before it leaves: the site has seen nothing of it.",
            HoldPhase::Response => "The response is held before it is delivered: the client has seen nothing of it.",
        }
    }

    /// How many milliseconds are left at `now` (since 1970) before it goes on by itself.
    /// `None` when the proxy did not say how long it holds, or `since` cannot be read.
    pub fn left_ms(&self, now: u64) -> Option<u64> {
        Some((epoch_ms(&self.since)? + self.timeout_ms?).saturating_sub(now))
    }
}

/// An RFC 3339 time as the index writes it (`2026-11-30T10:14:02.150+01:00`) in
/// milliseconds since 1970.
pub fn epoch_ms(stamp: &str) -> Option<u64> {
    let number = |range: std::ops::Range<usize>| stamp.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let rest = stamp.get(19..)?;
    let (fraction, zone) = match rest.strip_prefix('.') {
        Some(rest) => rest.split_at(rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len())),
        None => ("", rest),
    };
    let millis = format!("{fraction:0<3}").get(..3)?.parse::<i64>().ok()?;
    let offset_minutes = match zone {
        "Z" | "z" | "" => 0,
        zone => {
            let sign = if zone.starts_with('-') { -1 } else { 1 };
            sign * (zone.get(1..3)?.parse::<i64>().ok()? * 60 + zone.get(4..6)?.parse::<i64>().ok()?)
        }
    };
    // Days since 1970 of a date of the Gregorian calendar.
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + (153 * m + 2) / 5 + day - 1 - 719_468;
    u64::try_from(((days * 24 + hour) * 60 + minute - offset_minutes) * 60_000 + second * 1000 + millis).ok()
}

/// Milliseconds since 1970, now.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64)
}

/// `4 min 12 s`, `38 s`.
pub fn left_label(ms: u64) -> String {
    let seconds = ms.div_ceil(1000);
    match seconds {
        s if s >= 60 => format!("{} min {} s", s / 60, s % 60),
        s => format!("{s} s"),
    }
}

/// What can be done with the held body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyState {
    /// Text (or none yet): the field holds it and it can be changed.
    Text,
    /// Bytes that are no text: it goes on as it is.
    Binary(usize),
    /// Larger than the proxy takes into memory: it passes through as it is.
    TooLarge,
    /// Being asked for: it goes on as it is unless it arrives and is changed.
    Loading,
}

/// A text field of the pane, for the handlers that have to find it again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    Method,
    Url,
    Status,
    /// A header line's name (`false`) or value (`true`).
    Header(usize, bool),
    Body,
}

/// One held exchange as it is being looked at and changed.
pub struct BreakEdit {
    pub item: HeldItem,
    pub method: TextEdit,
    pub url: TextEdit,
    pub status: TextEdit,
    /// The header lines, in the order they go in. A line that is switched off is left out.
    pub headers: Vec<Field>,
    pub header_edits: Vec<RowEdit>,
    pub body: TextEdit,
    pub body_state: BodyState,
    /// The body is shown as JSON: it can be indented.
    pub json: bool,
    /// Why it was not let go: the proxy's words where it was the proxy that refused.
    pub error: String,
    /// The proxy has been asked to let it go and has not answered yet.
    pub busy: bool,
    /// The bytes each line came with, beside `headers` and moved with them (`None`: a line
    /// added here): a line that still shows the text its bytes are shown as goes back with
    /// those bytes, also when they are not text.
    originals: Vec<Option<Vec<u8>>>,
    /// A held HTTP/2 request's pseudo-headers, as they came: no rows to edit. They go back
    /// first and as they were, and the proxy has them say what method and URL say.
    pseudo: Vec<(String, Vec<u8>)>,
}

fn shown_value(value: &[u8]) -> String {
    String::from_utf8_lossy(value).into_owned()
}

/// What can be done with a held body, and its text when it is text.
fn body_shown(item: &HeldItem) -> (BodyState, String) {
    match &item.body {
        _ if item.body_too_large => (BodyState::TooLarge, String::new()),
        Some(bytes) if !crate::compose::draft::is_text(bytes) => (BodyState::Binary(bytes.len()), String::new()),
        Some(bytes) => (BodyState::Text, String::from_utf8_lossy(bytes).into_owned()),
        // Listed with a length: it is there, and is asked for.
        None if item.body_length.is_some() => (BodyState::Loading, String::new()),
        None => (BodyState::Text, String::new()),
    }
}

/// Whether the body is shown as JSON: its content type says so, or its text looks it.
fn looks_json(item: &HeldItem, text: &str) -> bool {
    let content_type = item.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("content-type")).map(|(_, value)| shown_value(value).to_ascii_lowercase());
    content_type.as_deref().is_some_and(|t| t.contains("json")) || (content_type.is_none() && text.trim_start().starts_with(['{', '[']))
}

/// The body of hold `id`, as `breakpoints body` gives it.
fn body_of(control: &Path, id: u64) -> Result<Option<Vec<u8>>, String> {
    let reply = ask(control, &json!({"cmd": "breakpoints", "op": "body", "id": id}), Some(geist_core::control::REQUEST_TIMEOUT))?;
    match &reply["body_b64"] {
        Value::String(encoded) => BASE64.decode(encoded).map(Some).map_err(|e| format!("the proxy's answer holds a body that is not base64: {e}")),
        _ => Ok(None),
    }
}

impl BreakEdit {
    pub fn of(item: HeldItem) -> BreakEdit {
        let is_pseudo = |name: &str| item.phase == HoldPhase::Request && name.starts_with(':');
        let pseudo = item.headers.iter().filter(|(name, _)| is_pseudo(name)).cloned().collect();
        let lines: Vec<&(String, Vec<u8>)> = item.headers.iter().filter(|(name, _)| !is_pseudo(name)).collect();
        let headers: Vec<Field> = lines.iter().map(|(name, value)| Field::new(name.clone(), shown_value(value))).collect();
        let originals = lines.iter().map(|(_, value)| Some(value.clone())).collect();
        let (body_state, text) = body_shown(&item);
        let json = looks_json(&item, &text);
        let mut edit = BreakEdit {
            method: TextEdit::new(item.method.clone()),
            url: TextEdit::new(item.url.clone()),
            status: TextEdit::new(item.status.map(|status| status.to_string()).unwrap_or_default()),
            headers,
            header_edits: Vec::new(),
            body: TextEdit::new(text),
            body_state,
            json,
            error: String::new(),
            busy: false,
            originals,
            pseudo,
            item,
        };
        crate::compose::set_rows(&mut edit.header_edits, &edit.headers);
        edit
    }

    /// The pseudo-headers of a held HTTP/2 request as they will go: what the method and
    /// the URL as they now stand make of them (a URL that is no URL yet: as they were).
    pub fn pseudo_shown(&self) -> Vec<(String, String)> {
        let url = geist_core::rules::Url::parse(self.url.text.trim());
        self.pseudo
            .iter()
            .map(|(name, held)| {
                let now = match (name.as_str(), &url) {
                    (":method", _) => Some(self.method.text.trim().to_string()),
                    (":scheme", Some(url)) => Some(url.scheme.clone()),
                    (":authority", Some(url)) => Some(url.authority()),
                    (":path", Some(url)) => Some(url.path_and_query()),
                    _ => None,
                };
                (name.clone(), now.unwrap_or_else(|| shown_value(held)))
            })
            .collect()
    }

    /// Whether its body is still to be asked of the proxy.
    pub fn wants_body(&self) -> bool {
        self.body_state == BodyState::Loading
    }

    /// The body the proxy gave, for a pane that was waiting for it.
    pub fn body_arrived(&mut self, body: Option<Vec<u8>>) {
        if !self.wants_body() {
            return;
        }
        self.item.body = body;
        let (state, text) = body_shown(&self.item);
        self.json = looks_json(&self.item, &text);
        self.body_state = state;
        self.body.replace_text(text);
    }

    /// Takes what the header fields say into the lines.
    pub fn absorb(&mut self) {
        self.headers = crate::compose::rows_of(&self.header_edits, &self.headers);
        self.error.clear();
    }

    /// Changes the rows, each with the bytes it came with.
    fn rows(&mut self, change: impl FnOnce(&mut Vec<(Field, Option<Vec<u8>>)>)) {
        self.absorb();
        let mut rows: Vec<(Field, Option<Vec<u8>>)> = std::mem::take(&mut self.headers).into_iter().zip(std::mem::take(&mut self.originals)).collect();
        change(&mut rows);
        (self.headers, self.originals) = rows.into_iter().unzip();
        crate::compose::set_rows(&mut self.header_edits, &self.headers);
    }

    pub fn add_row(&mut self) {
        self.rows(|rows| rows.push((Field::new("", ""), None)));
    }

    pub fn remove_row(&mut self, at: usize) {
        self.rows(|rows| {
            if at < rows.len() {
                rows.remove(at);
            }
        });
    }

    /// One place up (`-1`) or down (`1`): the order is what goes out.
    pub fn move_row(&mut self, at: usize, by: isize) {
        self.rows(|rows| {
            if let Some(to) = at.checked_add_signed(by).filter(|to| *to < rows.len() && at < rows.len()) {
                rows.swap(at, to);
            }
        });
    }

    pub fn toggle_row(&mut self, at: usize) {
        self.rows(|rows| {
            if let Some((row, _)) = rows.get_mut(at) {
                row.on = !row.on;
            }
        });
    }

    /// Indents the body as JSON. `Err` says why it is not JSON; the text is then untouched.
    pub fn format_json(&mut self) -> Result<(), String> {
        serde_json::from_str::<serde::de::IgnoredAny>(&self.body.text).map_err(|e| format!("the body is not JSON: {e}"))?;
        let indented = geist_core::render::indent_json(self.body.text.as_bytes()).ok_or("the body is not JSON")?;
        self.body.replace_text(indented);
        Ok(())
    }

    /// The lines as they would go: those that are switched on, a line nothing was typed
    /// into left out, a value that was not text as the bytes it came with.
    fn lines(&self) -> Vec<(String, Vec<u8>)> {
        let pseudo = self.pseudo.iter().cloned();
        pseudo.chain(self.headers
            .iter()
            .zip(&self.header_edits)
            .zip(&self.originals)
            .map(|((field, edit), original)| (field.on, edit.name.text.to_string(), edit.value.text.to_string(), original))
            .filter(|(on, name, value, _)| *on && !(name.is_empty() && value.is_empty()))
            .map(|(_, name, value, original)| {
                let bytes = original.as_ref().filter(|original| shown_value(original) == value).cloned().unwrap_or_else(|| value.into_bytes());
                (name, bytes)
            }))
            .collect()
    }

    /// The `edit` of `breakpoints resume`: what differs from what is held, and nothing
    /// else. `Ok(None)` when nothing does: the exchange then goes on with `"edit": null`,
    /// exactly as it came. `Err` is what cannot be said as an edit (a status that is no
    /// number); whether an edit can be made is the proxy's to say.
    pub fn edit(&self) -> Result<Option<Value>, String> {
        let mut edit = serde_json::Map::new();
        match self.item.phase {
            HoldPhase::Request => {
                if self.method.text.trim() != self.item.method {
                    edit.insert("method".into(), self.method.text.trim().into());
                }
                if self.url.text.trim() != self.item.url {
                    edit.insert("url".into(), self.url.text.trim().into());
                }
            }
            HoldPhase::Response => {
                let typed = self.status.text.trim();
                let status = typed.parse::<u16>().map_err(|_| format!("Status {typed:?} is not a number such as 200."))?;
                if Some(status) != self.item.status {
                    edit.insert("status".into(), status.into());
                }
            }
        }
        let lines = self.lines();
        if lines != self.item.headers {
            let pairs: Vec<Value> = lines
                .iter()
                .map(|(name, value)| match std::str::from_utf8(value) {
                    Ok(text) => json!([name, text]),
                    Err(_) => json!([name, {"base64": BASE64.encode(value)}]),
                })
                .collect();
            edit.insert("headers".into(), pairs.into());
        }
        if self.body_state == BodyState::Text && self.body.text.as_bytes() != self.item.body.as_deref().unwrap_or_default() {
            edit.insert("body_b64".into(), BASE64.encode(self.body.text.as_bytes()).into());
        }
        Ok(if edit.is_empty() { None } else { Some(Value::Object(edit)) })
    }

    /// Whether anything was changed (or cannot be read as a change).
    pub fn changed(&self) -> bool {
        !matches!(self.edit(), Ok(None))
    }

    fn field(&mut self, slot: Slot) -> Option<&mut TextEdit> {
        Some(match slot {
            Slot::Method => &mut self.method,
            Slot::Url => &mut self.url,
            Slot::Status => &mut self.status,
            Slot::Header(at, value) => {
                let row = self.header_edits.get_mut(at)?;
                if value { &mut row.value } else { &mut row.name }
            }
            Slot::Body => &mut self.body,
        })
    }
}

/// What the window holds of the exchanges that are held.
pub struct HeldUi {
    /// What the proxy last said is held, the one held longest first.
    pub list: Vec<HeldItem>,
    /// The held exchanges that were looked at, each with what was typed: by hold.
    pub edits: HashMap<u64, BreakEdit>,
    /// A hold that is shown whatever row is selected: one whose exchange has no row (it
    /// is not recorded, or was cleared from the list).
    pub pinned: Option<u64>,
    /// An exchange whose hold ended while its pane was open, and how the index said it
    /// ended (`resumed`, `edited`, `aborted`, `timeout`), when it said: what
    /// [`WinState::hold_notice`] puts into words.
    pub notice: Option<(u64, Option<&'static str>)>,
    /// What the proxy answered when a hold that has no pane could not be let go.
    pub error: String,
    /// Why the proxy could not be asked what it holds.
    pub list_error: String,
    /// The holds this window let go itself: their going is no news.
    let_go: HashSet<u64>,
    reading: bool,
    /// A line of the index said that a hold began or ended: the proxy is asked again
    /// once the reading that is under way has come back.
    stale: bool,
    pub(crate) read_at: f64,
    /// When the pane last counted the time that is left down.
    pub(crate) ticked_at: f64,
    /// The model's count of hold changes that the list was last asked for.
    seen: u64,
    /// The time the pane counts from, when it is not the clock's: a picture of the window
    /// must not change with the time of day. What is held is then what the picture was
    /// given, and the proxy is not asked.
    pub now: Option<u64>,
    scratch: TextEdit,
}

impl Default for HeldUi {
    fn default() -> Self {
        HeldUi {
            list: Vec::new(),
            edits: HashMap::new(),
            pinned: None,
            notice: None,
            error: String::new(),
            list_error: String::new(),
            let_go: HashSet::new(),
            reading: false,
            stale: false,
            read_at: f64::MIN,
            ticked_at: f64::MIN,
            seen: 0,
            now: None,
            scratch: TextEdit::new(""),
        }
    }
}

impl HeldUi {
    pub fn item(&self, id: u64) -> Option<&HeldItem> {
        self.list.iter().find(|item| item.id == id)
    }

    /// The hold exchange `seq` is in, as the proxy listed it.
    pub fn of_seq(&self, seq: u64) -> Option<&HeldItem> {
        self.list.iter().find(|item| item.seq == seq && seq != 0)
    }

    pub fn now(&self) -> u64 {
        self.now.unwrap_or_else(now_ms)
    }

    /// The field a handler asked for; a scratch field when its hold is gone.
    pub fn edit(&mut self, id: u64, slot: Slot) -> &mut TextEdit {
        match self.edits.get_mut(&id).and_then(|edit| edit.field(slot)) {
            Some(field) => field,
            None => &mut self.scratch,
        }
    }

    /// Takes a list the proxy gave: what is not held any more loses its pane, what is
    /// newly held gets one when it is looked at. Returns the holds that are gone and were
    /// not let go from here, each with its exchange.
    fn take(&mut self, list: Vec<HeldItem>) -> Vec<(u64, u64)> {
        let gone: Vec<(u64, u64)> = self.list.iter().filter(|was| !list.iter().any(|item| item.id == was.id)).map(|was| (was.id, was.seq)).collect();
        self.list = list;
        self.edits.retain(|id, _| self.list.iter().any(|item| item.id == *id));
        if self.pinned.is_some_and(|id| self.item(id).is_none()) {
            self.pinned = None;
        }
        gone.into_iter().filter(|(id, _)| !self.let_go.remove(id)).collect()
    }
}

/// Why a hold ended, as the index said it, in words for the person.
fn ended_how(event: Option<&str>, stopped: bool) -> &'static str {
    match event {
        Some("resumed") if stopped => "the proxy stopped, and it went on as it was",
        Some("resumed") => "it was resumed from somewhere else, as it was",
        Some("edited") => "it was resumed from somewhere else, with changes",
        Some("aborted") => "it was aborted from somewhere else, or its client went away",
        Some("timeout") => "nobody answered in time, and it went on as it was",
        _ if stopped => "the proxy stopped",
        _ => "it was resumed or aborted from somewhere else, or its time ran out",
    }
}

fn list(control: &Path) -> Result<Vec<HeldItem>, String> {
    let reply = ask(control, &json!({"cmd": "breakpoints", "op": "list"}), Some(geist_core::control::REQUEST_TIMEOUT))?;
    Ok(reply["held"].as_array().into_iter().flatten().filter_map(HeldItem::from_json).collect())
}

impl WinState {
    /// Asks the proxy what it holds, on a worker.
    pub fn read_held(&mut self) {
        let Some((control, _)) = self.proxy() else {
            self.nothing_is_held();
            return;
        };
        // A picture of the window shows what it was told is held, and asks nobody.
        if self.held.now.is_some() {
            return;
        }
        if self.held.reading {
            self.held.stale = true;
            return;
        }
        (self.held.reading, self.held.stale) = (true, false);
        let again = control.clone();
        self.jobs.run(move || Done::Held { result: list(&control), control }, move |why| Done::Held { control: again, result: Err(why) });
    }

    /// Without a proxy nothing is held: whatever pane was open says why it is gone.
    fn nothing_is_held(&mut self) {
        if !self.held.list.is_empty() {
            self.held_arrived_list(Vec::new());
        }
    }

    /// The model's holds have changed since the proxy was last asked: ask again. Called
    /// when the feed has brought lines.
    pub(crate) fn follow_holds(&mut self) {
        let now = self.model.holds_version();
        if now != self.held.seen {
            self.held.seen = now;
            self.read_held();
        }
        if self.model.stopped() {
            self.nothing_is_held();
        }
    }

    /// Whether the proxy is to be asked now and then what it holds: something is held, or
    /// a breakpoint is switched on (an exchange that is not recorded is held without a
    /// line in the index to say so).
    pub fn watches_holds(&self) -> bool {
        self.proxy().is_some() && (self.model.held_count() > 0 || !self.held.list.is_empty() || self.rules.breakpoints_on())
    }

    pub(crate) fn held_arrived(&mut self, control: &Path, result: Result<Vec<HeldItem>, String>) {
        self.held.reading = false;
        if self.feed.control() != Some(control) {
            return;
        }
        match result {
            Ok(list) => {
                self.held.list_error.clear();
                self.held_arrived_list(list);
            }
            Err(why) => self.held.list_error = format!("the proxy could not be asked what it holds: {why}"),
        }
        if std::mem::take(&mut self.held.stale) {
            self.read_held();
        }
    }

    fn held_arrived_list(&mut self, list: Vec<HeldItem>) {
        let shown = self.shown_hold().map(|edit| edit.item.id);
        for (id, seq) in self.held.take(list) {
            // Only the one that was being looked at is worth a word.
            if shown == Some(id) {
                let event = self.model.released(seq).filter(|(ended, _)| *ended == id).map(|(_, event)| event);
                // Said where its pane was; of one that has no row, in the status line.
                if seq != 0 && self.selected == Some(seq) {
                    self.held.notice = Some((seq, event));
                } else {
                    self.status.notice = format!("The exchange that was shown is not held any more: {}.", ended_how(event, self.model.stopped() || self.proxy().is_none()));
                }
            }
        }
        self.sync_hold();
    }

    /// How many exchanges are held, as far as the window knows: what the index says, or
    /// what the proxy listed when that is more (an exchange that is not recorded has no
    /// line in the index).
    pub fn held_count(&self) -> usize {
        if self.proxy().is_none() { 0 } else { self.model.held_count().max(self.held.list.len()) }
    }

    /// What is to be said of the exchange whose hold ended while its pane was open: the
    /// exchange, and the sentence. Put into words when it is asked for: a proxy that
    /// stops lets what it holds go on a moment before the window learns that it stopped.
    pub fn hold_notice(&self) -> Option<(u64, String)> {
        let (seq, event) = self.held.notice?;
        Some((seq, format!("Exchange {seq} is not held any more: {}.", ended_how(event, self.model.stopped() || self.proxy().is_none()))))
    }

    /// The hold the pane is for: the pinned one, else the one the selected exchange is in.
    pub fn shown_item(&self) -> Option<&HeldItem> {
        match self.held.pinned {
            Some(id) => self.held.item(id),
            None => self.selected.and_then(|seq| self.held.of_seq(seq)),
        }
    }

    /// The pane's state for the hold that is shown.
    pub fn shown_hold(&self) -> Option<&BreakEdit> {
        self.shown_item().and_then(|item| self.held.edits.get(&item.id))
    }

    /// Gives the hold that is shown its pane, when it has none yet. Called whenever what
    /// is held or what is selected may have changed.
    pub(crate) fn sync_hold(&mut self) {
        if let Some(item) = self.shown_item().cloned()
            && !self.held.edits.contains_key(&item.id)
        {
            let id = item.id;
            let pane = BreakEdit::of(item);
            // Its body, once: the pane keeps it from then on.
            if pane.wants_body()
                && let Some((control, _)) = self.proxy()
            {
                let again = control.clone();
                self.jobs.run(move || Done::HeldBody { result: body_of(&control, id), id, control }, move |why| Done::HeldBody { control: again, id, result: Err(why) });
            }
            self.held.edits.insert(id, pane);
        }
        // A notice is about the exchange that is selected, and goes with the selection.
        if self.held.notice.is_some_and(|(seq, _)| self.selected != Some(seq)) {
            self.held.notice = None;
        }
    }

    /// The bar's "Held": the next held exchange after the one that is shown, selected in
    /// the list when it has a row there, pinned when it has none.
    pub fn show_next_held(&mut self) {
        if self.held.list.is_empty() {
            return self.read_held();
        }
        let at = self.shown_item().and_then(|shown| self.held.list.iter().position(|item| item.id == shown.id));
        let next = self.held.list[at.map_or(0, |at| (at + 1) % self.held.list.len())].clone();
        self.screen = crate::window::Screen::Traffic;
        if next.seq != 0 && self.model.entry(next.seq).is_some() && self.rows().iter().any(|row| matches!(row, crate::model::Row::Entry { seq, .. } if *seq == next.seq)) {
            self.held.pinned = None;
            self.select(Some(next.seq));
            self.reveal = true;
        } else {
            self.held.pinned = Some(next.id);
        }
        self.sync_hold();
    }

    /// Execute: the held exchange goes on, with what was changed in its pane, or exactly
    /// as it came (`"edit": null`) when nothing was. Asked on a worker.
    pub fn execute_held(&mut self, id: u64) {
        self.let_go(&[id], false);
    }

    /// Abort: the held exchange ends where it is held.
    pub fn abort_held(&mut self, id: u64) {
        self.let_go(&[id], true);
    }

    /// Execute all: every held exchange goes on, the one held longest first; those whose
    /// pane was changed with their changes, the others as they came.
    pub fn execute_all_held(&mut self) {
        let ids: Vec<u64> = self.held.list.iter().map(|item| item.id).collect();
        self.let_go(&ids, false);
    }

    fn let_go(&mut self, ids: &[u64], abort: bool) {
        let Some((control, _)) = self.proxy() else {
            self.held.error = "no proxy is running here: nothing is held".into();
            return;
        };
        self.held.error.clear();
        for &id in ids {
            let mut pane = self.held.edits.get_mut(&id);
            // One answer at a time for a hold.
            if pane.as_ref().is_some_and(|pane| pane.busy) {
                continue;
            }
            let command = if abort {
                json!({"cmd": "breakpoints", "op": "abort", "id": id})
            } else {
                // An exchange nobody looked at goes on as it came.
                match pane.as_ref().map_or(Ok(None), |pane| pane.edit()) {
                    Ok(edit) => json!({"cmd": "breakpoints", "op": "resume", "id": id, "edit": edit}),
                    Err(why) => {
                        if let Some(pane) = &mut pane {
                            pane.error = why;
                        }
                        continue;
                    }
                }
            };
            if let Some(pane) = &mut pane {
                (pane.busy, pane.error) = (true, String::new());
            }
            self.held.let_go.insert(id);
            let (control, again) = (control.clone(), control.clone());
            self.jobs.run(
                move || Done::LetGo { result: ask(&control, &command, Some(geist_core::control::REQUEST_TIMEOUT)).map(|_| ()), id, control },
                move |why| Done::LetGo { control: again, id, result: Err(why) },
            );
        }
    }

    /// The body of hold `id` that its pane asked for.
    pub(crate) fn held_body_arrived(&mut self, control: &Path, id: u64, result: Result<Option<Vec<u8>>, String>) {
        if self.feed.control() != Some(control) {
            return;
        }
        let Some(pane) = self.held.edits.get_mut(&id) else { return };
        match result {
            Ok(body) => pane.body_arrived(body),
            // It goes on as it is: nothing of it can be changed here.
            Err(why) => pane.error = format!("The body could not be had from the proxy ({why}): it goes on as it is."),
        }
    }

    /// What the proxy answered to a resume or an abort of hold `id`.
    pub(crate) fn let_go_answered(&mut self, control: &Path, id: u64, result: Result<(), String>) {
        if self.feed.control() != Some(control) {
            return;
        }
        if let Err(why) = result {
            // It is still held (or went meanwhile: the list says which).
            self.held.let_go.remove(&id);
            match self.held.edits.get_mut(&id) {
                Some(pane) => (pane.busy, pane.error) = (false, why),
                None => self.held.error = why,
            }
        } else {
            self.held.error.clear();
        }
        self.read_held();
    }
}
