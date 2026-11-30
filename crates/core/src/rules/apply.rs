//! The places where the rules meet an exchange. [`request`], before a request leaves, and
//! [`response`], before a response head is delivered, are passed by every exchange; an
//! exchange whose body a rule wants ([`Ruled::wants_request_body`],
//! [`Answer::wants_body`]) also passes [`request_body`] and [`response_body`] with the body
//! it has read whole ([`super::body`]), or says that it could not ([`body_too_large`],
//! [`body_broke_off`]). The HTTP/1 path (`listener.rs`), the HTTP/2 path (`h2_inbound.rs`)
//! and the proxy's own requests (`replay.rs`) all pass through these and through nothing
//! else of the rules.
//!
//! With no rule switched on [`request`] answers [`Request::Untouched`] before anything is
//! copied or compared, and the caller goes on with what it had: the proxy is then, byte for
//! byte, the proxy without rules.
//!
//! The rule set is taken once per exchange, in [`request`], and kept with it ([`Ruled`]):
//! the response is judged by the rules its request left under, whatever was set meanwhile.
//!
//! **The record** is told here, and only here, what the rules did: their ids, the notes,
//! the request as it leaves where that is not the client's (`sent`, and the body as
//! `raw/NNNNNN.req.sent.bin` when that was changed), the response as it is delivered where
//! that is not the site's (`delivered`, `raw/NNNNNN.res.delivered.bin`).

use std::sync::Arc;

use super::body::{self, Coding, EDIT_CAP};
use super::{Active, Canned, CompiledRewrite, Incoming, Outgoing, RequestVerdict, Where, rewrite};
use crate::http1::{self, Header};
use crate::listener::Shared;
use crate::session::ExchangeWriter;

/// A request the rules let go on, and the rule set it goes on under.
pub(crate) struct Ruled {
    active: Arc<Active>,
    /// The request as it leaves.
    pub out: Outgoing,
    /// The client's request: what `out` is compared with to tell whether it differs.
    asked_method: String,
    asked_headers: Vec<Header>,
    /// The request body was changed: what left is not what the client sent, whatever the
    /// two heads say.
    body_changed: bool,
}

impl Ruled {
    /// Whether the request body is wanted whole before the request leaves: a body step of
    /// a rewrite rule that matches is for it.
    pub fn wants_request_body(&self) -> bool {
        self.active.wants_request_body(&self.out)
    }

    /// Whether the body that leaves is another than the client sent.
    pub fn body_changed(&self) -> bool {
        self.body_changed
    }

    /// Puts the request as it leaves on the record, where it is not the client's.
    fn record_sent(&self, record: &mut ExchangeWriter) {
        if self.body_changed || self.out.method != self.asked_method || self.out.url != self.out.asked_url || self.out.headers != self.asked_headers {
            record.sent(&self.out.method, &self.out.url, self.out.headers.clone());
        }
    }
}

/// What the rules made of a request.
pub(crate) enum Request {
    /// No rule is switched on: nothing was looked at.
    Untouched,
    /// It goes to the site as [`Ruled::out`] has it.
    Forward(Box<Ruled>),
    /// The proxy answers it with this; nothing goes to the site. The record has the rule
    /// and a note; the caller delivers the answer and records it as it does (for a request
    /// nobody is delivered the answer of: [`record_canned`]).
    Answer(Canned),
    /// The client gets no answer: its connection is closed (HTTP/2: its stream reset).
    /// The text is what the exchange failed with, for the record.
    Drop(String),
}

/// Asks the rules about a request that is about to leave, and puts on the record what
/// they did: the rules by id, and the request as it leaves where that differs from the
/// client's (`method`, `url`, `headers`).
pub(crate) fn request(shared: &Shared, record: &mut ExchangeWriter, method: &str, url: &str, headers: &[Header]) -> Request {
    let active = shared.rules();
    if active.is_empty() {
        return Request::Untouched;
    }
    let mut out = Outgoing::new(method, url, headers.to_vec());
    let verdict = active.on_request(&mut out);
    record.rules(&out.applied);
    for note in &out.notes {
        record.note(note);
    }
    let by = out.applied.last().cloned().unwrap_or_default();
    match verdict {
        // A breakpoint holds nothing before stage 4, task 4.
        RequestVerdict::Forward | RequestVerdict::Hold => {
            let ruled = Ruled { active, out, asked_method: method.to_string(), asked_headers: headers.to_vec(), body_changed: false };
            ruled.record_sent(record);
            Request::Forward(Box::new(ruled))
        }
        RequestVerdict::Answer(mut canned) => {
            record.note(&format!("answered by the proxy: rule {by} answered {}; nothing was sent to the site", canned.status));
            // What the client is not told: which file, or why none.
            if let Some(note) = canned.note.take() {
                record.note(&note);
            }
            Request::Answer(canned)
        }
        RequestVerdict::Drop => Request::Drop(format!("dropped by rule {by}: the exchange was ended without an answer; nothing was sent to the site")),
    }
}

fn side(where_: Where) -> &'static str {
    match where_ {
        Where::Request => "request",
        Where::Response => "response",
    }
}

fn ids(rules: &[&CompiledRewrite]) -> String {
    rules.iter().map(|rule| rule.id.as_str()).collect::<Vec<_>>().join(", ")
}

/// One body, all of it, through the body steps of `rules`: the changed body, when they
/// changed it, with `headers` then framed for it ([`body::reframe`]). A body under a
/// content coding is changed decoded and comes back so, its `content-encoding` line gone;
/// one that cannot be decoded is left alone, and `notes` says so. `by` gets the rules that
/// changed something. `keep_no_length`: the message is one HTTP/2 frames, and a head that
/// came without a `content-length` stays without.
fn edit(rules: &[&CompiledRewrite], where_: Where, headers: &mut Vec<Header>, body: &[u8], keep_no_length: bool, notes: &mut Vec<String>, by: &mut Vec<String>) -> Option<Vec<u8>> {
    if rules.is_empty() {
        return None;
    }
    let (ids, side) = (ids(rules), side(where_));
    let coding = body::coding(headers);
    let decoded;
    let plain: &[u8] = match &coding {
        Coding::Identity => body,
        Coding::Known(name) => match body::decode(headers, body) {
            Some(plain) => {
                decoded = plain;
                &decoded
            }
            None => {
                notes.push(format!(
                    "{ids}: the {side} body is said to be {name} and does not decode (or decodes to more than {} MiB): it was left as it was, and the body steps were not applied",
                    EDIT_CAP >> 20
                ));
                return None;
            }
        },
        Coding::Unknown(said) => {
            notes.push(format!("{ids}: the {side} body is under the content coding {said:?}, which the proxy cannot undo: it was left as it was, and the body steps were not applied"));
            return None;
        }
    };
    let mut current: Option<Vec<u8>> = None;
    let mut changed_by = Vec::new();
    for rule in rules {
        if let Some(next) = rewrite::apply_body(&rule.steps, where_, current.as_deref().unwrap_or(plain)) {
            current = Some(next);
            changed_by.push(rule.id.clone());
        }
    }
    let changed = current.filter(|changed| changed != plain)?;
    let had_length = http1::header(headers, "content-length").is_some();
    body::reframe(headers, changed.len(), matches!(coding, Coding::Known(_)));
    if keep_no_length && !had_length {
        headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
    }
    if let Coding::Known(name) = coding {
        notes.push(format!("{ids}: the {side} body came under content-encoding {name}: it was changed decoded and sent on as it then was, without the coding (not compressed again)"));
    }
    by.extend(changed_by);
    Some(changed)
}

/// The request body, read whole, through the body steps of the rewrite rules that match.
/// Returns the body to send when they changed it; the request's head ([`Ruled::out`]) is
/// then framed for it, and the record has the head and the body as they leave.
pub(crate) fn request_body(ruled: &mut Ruled, record: &mut ExchangeWriter, body: &[u8]) -> Option<Vec<u8>> {
    let rules = ruled.active.body_rules(Where::Request, &ruled.out);
    // A request with pseudo-headers is one HTTP/2 frames.
    let h2 = ruled.out.headers.first().is_some_and(|h| h.name.starts_with(':'));
    let (mut notes, mut by) = (Vec::new(), Vec::new());
    let changed = edit(&rules, Where::Request, &mut ruled.out.headers, body, h2, &mut notes, &mut by);
    for note in &notes {
        record.note(note);
    }
    let changed = changed?;
    ruled.body_changed = true;
    record.rules(&by);
    record.sent_body(&changed);
    ruled.record_sent(record);
    Some(changed)
}

/// Says on the record that a body a rule wanted was larger than [`EDIT_CAP`] and went on
/// as it came.
pub(crate) fn body_too_large(ruled: &Ruled, record: &mut ExchangeWriter, where_: Where) {
    let rules = ruled.active.body_rules(where_, &ruled.out);
    if !rules.is_empty() {
        record.note(&format!(
            "{}: the {} body is larger than {} MiB, the most that is taken into memory to be changed: it was passed on as it came, and the body steps were not applied",
            ids(&rules),
            side(where_),
            EDIT_CAP >> 20
        ));
    }
}

/// Says on the record that a body a rule wanted broke off before it was all there.
pub(crate) fn body_broke_off(ruled: &Ruled, record: &mut ExchangeWriter, where_: Where) {
    let rules = ruled.active.body_rules(where_, &ruled.out);
    if !rules.is_empty() {
        record.note(&format!("{}: the {} body broke off before it was all there: what had come of it was passed on as it came, and the body steps were not applied", ids(&rules), side(where_)));
    }
}

/// A response on its way to the client: the head to deliver, and what the rules still
/// want of its body.
pub(crate) struct Answer {
    pub status: u16,
    pub headers: Vec<Header>,
    /// The site's head, for an exchange under rules: what the head delivered is compared with.
    site: Option<(u16, Vec<Header>)>,
    wants_body: bool,
    body_changed: bool,
}

impl Answer {
    /// Whether the response body is wanted whole before anything of the response is
    /// delivered: a body step of a rewrite rule that matches is for it, and the response
    /// has a body.
    pub fn wants_body(&self) -> bool {
        self.wants_body
    }

    /// Whether the body that is delivered is another than the site sent.
    pub fn body_changed(&self) -> bool {
        self.body_changed
    }

    /// Puts the response as it is delivered on the record, where it is not the site's.
    fn record_delivered(&self, record: &mut ExchangeWriter) {
        if let Some((status, headers)) = &self.site
            && (self.body_changed || self.status != *status || self.headers != *headers)
        {
            record.delivered(self.status, self.headers.clone());
        }
    }
}

/// Records the response head as the site sent it (`status`, `headers`), asks the rules
/// about it, and returns the response as it is to be delivered: the site's head, or what
/// the rules made of it (then on the record as `delivered`). `bodiless`: the response has
/// no body by what it is (the answer to a `HEAD`, a 1xx, 204 or 304): no rule gives it one.
pub(crate) fn response(ruled: Option<&Ruled>, record: &mut ExchangeWriter, status: u16, headers: &[Header], bodiless: bool) -> Answer {
    let Some(ruled) = ruled else {
        record.response_head(status, headers.to_vec());
        return Answer { status, headers: headers.to_vec(), site: None, wants_body: false, body_changed: false };
    };
    let mut incoming = Incoming::new(status, headers.to_vec());
    // A breakpoint holds nothing before stage 4, task 4.
    let _ = ruled.active.on_response(&ruled.out, &mut incoming);
    record.rules(&incoming.applied);
    for note in &incoming.notes {
        record.note(note);
    }
    let wants_body = !bodiless && ruled.active.wants_response_body(&ruled.out, &incoming);
    let answer = Answer { status: incoming.status, headers: incoming.headers, site: Some((status, headers.to_vec())), wants_body, body_changed: false };
    answer.record_delivered(record);
    // Last: this writes the record to disk, with what was just said in it.
    record.response_head(status, headers.to_vec());
    answer
}

/// The response body, read whole, through the body steps of the rewrite rules that match.
/// Returns the body to deliver when they changed it; the head in `answer` is then framed
/// for it, and the record has the head and the body as they are delivered. `h2`: the
/// client is answered over HTTP/2.
pub(crate) fn response_body(ruled: &Ruled, record: &mut ExchangeWriter, answer: &mut Answer, body: &[u8], h2: bool) -> Option<Vec<u8>> {
    let rules = ruled.active.body_rules(Where::Response, &ruled.out);
    let (mut notes, mut by) = (Vec::new(), Vec::new());
    let changed = edit(&rules, Where::Response, &mut answer.headers, body, h2, &mut notes, &mut by);
    for note in &notes {
        record.note(note);
    }
    let changed = changed?;
    answer.body_changed = true;
    record.rules(&by);
    record.delivered_body(&changed);
    answer.record_delivered(record);
    Some(changed)
}

/// Puts an answer of the proxy's own on the record as the exchange's response, its body
/// read to the end (a mapped file piece by piece). With `head_only` (the request was a
/// `HEAD`) there is no body to record. An error is a file that could not be read to the
/// length its head was given: what was read of it is on the record.
pub(crate) async fn record_canned(record: &mut ExchangeWriter, canned: &mut Canned, head_only: bool) -> Result<(), String> {
    record.response_head(canned.status, canned.headers.clone());
    let mut read = Ok(());
    while !head_only {
        match canned.chunk().await {
            Ok(Some(piece)) => {
                let _ = record.response_body(&piece);
            }
            Ok(None) => break,
            Err(e) => {
                read = Err(format!("the answer could not be completed: {e}"));
                break;
            }
        }
    }
    record.response_done();
    read
}
