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
//! **Breakpoints.** An exchange a breakpoint holds passes two more places at each phase
//! it is held at: [`hold_request`] (or [`hold_response`]) says what is held, the caller
//! waits in [`super::hold::Holds::hold_as`] — beside whatever tells it that the client has
//! gone away — and [`request_released`] (or [`response_released`]) does what was decided:
//! go on, go on with an edit, or end. The wait is the caller's because only it can watch
//! its client; everything else about a hold is here.
//!
//! **The record** is told here, and only here, what the rules did: their ids, the notes,
//! the request as it leaves where that is not the client's (`sent`, and the body as
//! `raw/NNNNNN.req.sent.bin` when that was changed), the response as it is delivered where
//! that is not the site's (`delivered`, `raw/NNNNNN.res.delivered.bin`).

use std::sync::Arc;

use std::time::Instant;

use super::body::{self, Coding, EDIT_CAP};
use super::hold::{Decision, Edit, HeldHead, Holding, Phase};
use super::{Active, Canned, CompiledRewrite, Incoming, Outgoing, RequestVerdict, ResponseVerdict, Url, Where, rewrite};
use crate::session::Outcome;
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
    /// The breakpoint that holds the request before it leaves, until it has.
    hold: Option<String>,
    /// The hold that is under way.
    held: Option<HoldState>,
}

/// A hold between its beginning and its end.
struct HoldState {
    rule: String,
    since: Instant,
    /// The content coding the body was shown without.
    decoded: Option<&'static str>,
}

/// The body of a message a breakpoint is about to hold.
pub(crate) enum HeldBody<'a> {
    /// The message has none.
    None,
    /// All of it, as it would go on.
    Whole(&'a [u8]),
    /// It is larger than is taken into memory: it goes on as it came.
    TooLarge,
}

/// How a hold ended an exchange.
pub(crate) enum Ended {
    /// Aborted at the breakpoint: the exchange failed with this.
    Aborted(String),
    /// The client went away while its exchange was held.
    ClientGone,
}

impl Ended {
    /// What the exchange is recorded as.
    pub fn outcome(self) -> Outcome {
        match self {
            Ended::Aborted(why) => Outcome::Failed(why),
            Ended::ClientGone => Outcome::Incomplete,
        }
    }
}

impl Ruled {
    /// Whether the request body is wanted whole before the request leaves: a body step of
    /// a rewrite rule that matches is for it, or a breakpoint holds the request.
    pub fn wants_request_body(&self) -> bool {
        self.hold.is_some() || self.active.wants_request_body(&self.out)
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
        RequestVerdict::Forward | RequestVerdict::Hold => {
            // Held or not, it goes on from here: the caller holds it ([`hold_request`]).
            let hold = matches!(verdict, RequestVerdict::Hold).then(|| active.breakpoint(&out, Phase::Request).map(str::to_string)).flatten();
            let ruled = Ruled { active, out, asked_method: method.to_string(), asked_headers: headers.to_vec(), body_changed: false, hold, held: None };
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
    /// The response has no body by what it is: an edit cannot give it one.
    bodiless: bool,
    /// The breakpoint that holds the response before it is delivered, until it has been.
    hold: Option<String>,
    held: Option<HoldState>,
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
        return Answer { status, headers: headers.to_vec(), site: None, wants_body: false, body_changed: false, bodiless, hold: None, held: None };
    };
    let mut incoming = Incoming::new(status, headers.to_vec());
    let verdict = ruled.active.on_response(&ruled.out, &mut incoming);
    record.rules(&incoming.applied);
    for note in &incoming.notes {
        record.note(note);
    }
    // Held or not, it goes on from here: the caller holds it ([`hold_response`]).
    let hold = (verdict == ResponseVerdict::Hold).then(|| ruled.active.breakpoint(&ruled.out, Phase::Response).map(str::to_string)).flatten();
    // A breakpoint shows the body, and takes another in its place: it wants it whole too.
    let wants_body = !bodiless && (hold.is_some() || ruled.active.wants_response_body(&ruled.out, &incoming));
    let answer = Answer { status: incoming.status, headers: incoming.headers, site: Some((status, headers.to_vec())), wants_body, body_changed: false, bodiless, hold, held: None };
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

/// The body as a hold shows it: without its content coding where that can be undone.
fn shown(headers: &[Header], body: &HeldBody<'_>) -> (Option<Vec<u8>>, Option<&'static str>) {
    let HeldBody::Whole(bytes) = body else { return (None, None) };
    match body::coding(headers) {
        Coding::Known(name) => match body::decode(headers, bytes) {
            Some(plain) => (Some(plain), Some(name)),
            // As it is: what does not decode is shown, and replaced, as the bytes it is.
            None => (Some(bytes.to_vec()), None),
        },
        _ => (Some(bytes.to_vec()), None),
    }
}

/// What the record says of an exchange that ends while it is held, however it ends.
fn holding_note(rule: &str, phase: Phase) -> String {
    format!("{rule}: the exchange was held at the {} when it ended (the proxy was stopped, which lets go of what is held)", phase.as_str())
}

fn too_large_note(rule: &str, phase: Phase) -> String {
    format!(
        "{rule}: the {} body is larger than {} MiB, the most that is taken into memory: the exchange was held without its body, which went on as it came and could not be replaced",
        phase.as_str(),
        EDIT_CAP >> 20
    )
}

/// The lines of an HTTP/2 request that say what its method and URL say, made to say it.
fn sync_pseudo(out: &mut Outgoing) {
    let Some(url) = Url::parse(&out.url) else { return };
    let method = out.method.clone();
    for h in &mut out.headers {
        match h.name.as_str() {
            ":method" if h.value != method.as_bytes() => h.value = method.clone().into_bytes(),
            ":scheme" if !h.value.eq_ignore_ascii_case(url.scheme.as_bytes()) => h.value = url.scheme.clone().into_bytes(),
            ":path" if h.value != url.path_and_query().as_bytes() => h.value = url.path_and_query().into_bytes(),
            // Left as it is spelled while it names the URL's host and port.
            ":authority" => {
                let named = Url::parse(&format!("{}://{}/", url.scheme, String::from_utf8_lossy(&h.value)));
                if !named.is_some_and(|named| named.host == url.host && named.port == url.port) {
                    h.value = url.authority().into_bytes();
                }
            }
            _ => {}
        }
    }
}

/// What an edit did to a message: whether its lines and its body were changed, and
/// whether framing lines the edit gave were not used ([`edit_message`]).
struct Edited {
    lines: bool,
    body: bool,
    framing_kept: bool,
}

/// Makes an edit's lines and body those of a message, and frames the message for the body
/// it then has. `whole` is the body when it is all here (`None`: there is none, or it goes
/// on as it came). A message whose body is not here keeps the lines that frame it
/// (`Content-Length`, `Transfer-Encoding`) as they were, whatever the edit's lines say of
/// them: there is no body to frame anew, and a length the body does not have would go out.
fn edit_message(headers: &mut Vec<Header>, whole: &mut Option<Vec<u8>>, lines: Option<Vec<Header>>, new_body: Option<Vec<u8>>, decoded: Option<&'static str>, keep_no_length: bool) -> Edited {
    // What was shown of the body: what the edit's is compared with.
    let was_shown = match (&new_body, whole.as_deref()) {
        (Some(_), Some(raw)) if decoded.is_some() => body::decode(headers, raw),
        (Some(_), Some(raw)) => Some(raw.to_vec()),
        _ => None,
    };
    let lines_changed = lines.as_ref().is_some_and(|lines| lines != headers);
    let framing = |headers: &[Header]| headers.iter().enumerate().filter(|(_, h)| rewrite::frames(&h.name)).map(|(at, h)| (at, h.clone())).collect::<Vec<_>>();
    let framed_before = framing(headers);
    if let Some(lines) = lines.filter(|_| lines_changed) {
        *headers = lines;
    }
    let mut framing_kept = false;
    let no_body_here = whole.is_none() && new_body.as_ref().is_none_or(|new| new.is_empty());
    if lines_changed && no_body_here && framing(headers).iter().map(|(_, h)| h).ne(framed_before.iter().map(|(_, h)| h)) {
        headers.retain(|h| !rewrite::frames(&h.name));
        for (at, line) in framed_before {
            headers.insert(at.min(headers.len()), line);
        }
        framing_kept = true;
    }
    let body_changed = match new_body {
        // An empty body for a message that had none is no change.
        Some(new) if was_shown.as_deref() != Some(&new[..]) && !(whole.is_none() && new.is_empty()) => {
            *whole = Some(new);
            true
        }
        _ => false,
    };
    if let Some(body) = whole.as_deref().filter(|_| lines_changed || body_changed) {
        let had_length = http1::header(headers, "content-length").is_some();
        let framed = had_length || http1::header(headers, "transfer-encoding").is_some();
        // A message without a body and without a word about one stays so.
        if body_changed || framed || !body.is_empty() {
            body::reframe(headers, body.len(), body_changed && decoded.is_some());
            if keep_no_length && !had_length {
                headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
            }
        }
    }
    Edited { lines: lines_changed, body: body_changed, framing_kept }
}

fn framing_kept_note(rule: &str, phase: Phase) -> String {
    format!(
        "{rule}: the edit's Content-Length and Transfer-Encoding lines were not used: the {} body is not here to be framed anew (there is none, \
         or it goes on as it came), so the message went on framed as it was",
        phase.as_str()
    )
}

fn changes(parts: &[(&'static str, bool)]) -> String {
    let named: Vec<&str> = parts.iter().filter(|(_, changed)| *changed).map(|(name, _)| *name).collect();
    match named.as_slice() {
        [] => String::new(),
        [one] => one.to_string(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

/// Says what is held of a request a breakpoint holds before it leaves; `None` when none
/// does. `body` is its body as it would leave. The caller then waits for
/// [`super::hold::Holds::hold_as`] and hands what comes of it to [`request_released`].
pub(crate) fn hold_request(ruled: &mut Ruled, record: &mut ExchangeWriter, body: HeldBody<'_>) -> Option<Holding> {
    let rule = ruled.hold.take()?;
    let (shown, decoded) = shown(&ruled.out.headers, &body);
    let too_large = matches!(body, HeldBody::TooLarge);
    ruled.held = Some(HoldState { rule: rule.clone(), since: Instant::now(), decoded });
    record.holding(Some(holding_note(&rule, Phase::Request)));
    Some(Holding {
        seq: record.seq(),
        phase: Phase::Request,
        rule,
        head: HeldHead { method: ruled.out.method.clone(), url: ruled.out.url.clone(), status: None, headers: ruled.out.headers.clone() },
        body: shown,
        body_too_large: too_large,
        decoded_from: decoded,
        // A request without a body can be given one.
        takes_body: !too_large,
    })
}

/// What a hold that is over says of itself, for the notes; `Err` when it ended the
/// exchange. `Ok(Some(edit))`: there is an edit to make.
fn released(held: &HoldState, phase: Phase, record: &mut ExchangeWriter, decision: Option<Decision>, too_large: bool, max: usize, nothing: &str) -> Result<Option<Edit>, Ended> {
    record.holding(None);
    let (rule, at) = (&held.rule, phase.as_str());
    let ms = held.since.elapsed().as_millis();
    // An exchange that was not held was not touched by its breakpoint.
    if let Some(Decision::NotHeld { full }) = decision {
        record.note(&match full {
            true => format!("{rule}: not held at the {at}: {max} exchanges were held already, which is the most at once; it passed as it was"),
            false => format!("{rule}: not held at the {at}: the proxy was stopping; it passed as it was"),
        });
        return Ok(None);
    }
    record.rules(std::slice::from_ref(rule));
    if too_large {
        record.note(&too_large_note(rule, phase));
    }
    match decision {
        None => {
            record.note(&format!("{rule}: the client went away while its exchange was held at the {at} ({ms} ms): aborted by the client; {nothing}"));
            Err(Ended::ClientGone)
        }
        Some(Decision::Abort) => Err(Ended::Aborted(format!("aborted at breakpoint {rule}, where it was held at the {at} for {ms} ms: {nothing}"))),
        Some(Decision::TimedOut) => {
            record.note(&format!("{rule}: held at the {at} for {ms} ms; nobody answered in that time: resumed unchanged"));
            Ok(None)
        }
        Some(Decision::Resume(None)) | Some(Decision::NotHeld { .. }) => {
            record.note(&format!("{rule}: held at the {at} for {ms} ms, resumed unchanged"));
            Ok(None)
        }
        Some(Decision::Resume(Some(edit))) => Ok(Some(edit)),
    }
}

fn decoded_note(rule: &str, phase: Phase, coding: &str) -> String {
    format!("{rule}: the {} body came under content-encoding {coding} and was shown decoded: the body put in its place went on as it is, without the coding (not compressed again)", phase.as_str())
}

/// Does what was decided about a held request: `decision` is what the wait ended with,
/// `None` when the client went away first. `whole` is the request body when it is all
/// here, and has the edit's body afterwards when the edit gave one. `Err`: the exchange
/// ends here, and nothing was sent to the site.
pub(crate) fn request_released(shared: &Shared, ruled: &mut Ruled, record: &mut ExchangeWriter, decision: Option<Decision>, whole: &mut Option<Vec<u8>>, too_large: bool) -> Result<(), Ended> {
    let Some(held) = ruled.held.take() else { return Ok(()) };
    let Some(edit) = released(&held, Phase::Request, record, decision, too_large, shared.holds.max(), "nothing was sent to the site")? else { return Ok(()) };
    let ms = held.since.elapsed().as_millis();
    let out = &mut ruled.out;
    // A request with pseudo-headers is one HTTP/2 frames.
    let h2 = out.headers.first().is_some_and(|h| h.name.starts_with(':'));
    let method_changed = edit.method.as_ref().is_some_and(|method| *method != out.method);
    if let Some(method) = edit.method.filter(|_| method_changed) {
        out.method = method;
    }
    let url_changed = edit.url.as_ref().is_some_and(|url| *url != out.url);
    let lines_given = edit.headers.is_some();
    // What the edit's lines are not to decide: the pseudo-headers, and a Host line it
    // leaves as it was.
    let held_pseudo: Vec<Header> = out.headers.iter().filter(|h| h.name.starts_with(':')).cloned().collect();
    let held_host = http1::header(&out.headers, "host").map(|value| value.to_vec());
    let Edited { lines: lines_changed, body: body_changed, framing_kept } = edit_message(&mut out.headers, whole, edit.headers, edit.body, held.decoded, h2);
    if framing_kept {
        record.note(&framing_kept_note(&held.rule, Phase::Request));
    }
    // An HTTP/2 request's pseudo-headers are not lines an edit moves, drops or changes:
    // those that were held go first again, in their order, and say what method and URL say.
    if h2 && lines_given {
        out.headers.retain(|h| !h.name.starts_with(':'));
        out.headers.splice(0..0, held_pseudo);
    }
    if let Some(url) = edit.url.filter(|_| url_changed) {
        let host_kept = http1::header(&out.headers, "host").map(|value| value.to_vec()) == held_host;
        match lines_given {
            // The lines are as they were given, but for a Host line the edit left as it
            // was: that follows the URL, as when the URL alone is edited.
            true if !host_kept => out.url = url,
            // As for a rewrite: the Host line follows a URL that names another host.
            _ => rewrite::retarget(out, url),
        }
    }
    sync_pseudo(out);
    let what = changes(&[("the method", method_changed), ("the URL", url_changed), ("the headers", lines_changed), ("the body", body_changed)]);
    record.note(&match what.is_empty() {
        true => format!("{}: held at the request for {ms} ms, resumed unchanged (the edit changed nothing)", held.rule),
        false => format!("{}: held at the request for {ms} ms, resumed with changes to {what}", held.rule),
    });
    if body_changed {
        if let Some(coding) = held.decoded {
            record.note(&decoded_note(&held.rule, Phase::Request, coding));
        }
        ruled.body_changed = true;
        record.sent_body(whole.as_deref().unwrap_or_default());
    }
    ruled.record_sent(record);
    Ok(())
}

/// Says what is held of a response a breakpoint holds before it is delivered; `None`
/// when none does. `body` is its body as it would be delivered.
pub(crate) fn hold_response(ruled: &Ruled, record: &mut ExchangeWriter, answer: &mut Answer, body: HeldBody<'_>) -> Option<Holding> {
    let rule = answer.hold.take()?;
    let (shown, decoded) = shown(&answer.headers, &body);
    let too_large = matches!(body, HeldBody::TooLarge);
    answer.held = Some(HoldState { rule: rule.clone(), since: Instant::now(), decoded });
    record.holding(Some(holding_note(&rule, Phase::Response)));
    Some(Holding {
        seq: record.seq(),
        phase: Phase::Response,
        rule,
        head: HeldHead { method: ruled.out.method.clone(), url: ruled.out.url.clone(), status: Some(answer.status), headers: answer.headers.clone() },
        body: shown,
        body_too_large: too_large,
        decoded_from: decoded,
        takes_body: !too_large && !answer.bodiless,
    })
}

/// Does what was decided about a held response, as [`request_released`] does for a
/// request. `whole` is the response body when it is all here. `h2`: the client is answered
/// over HTTP/2. `Err`: the exchange ends here, and nothing of the response was delivered.
pub(crate) fn response_released(shared: &Shared, record: &mut ExchangeWriter, answer: &mut Answer, decision: Option<Decision>, whole: &mut Option<Vec<u8>>, too_large: bool, h2: bool) -> Result<(), Ended> {
    let Some(held) = answer.held.take() else { return Ok(()) };
    let nothing = format!("the site had answered {}, and nothing of it was delivered", answer.status);
    let Some(edit) = released(&held, Phase::Response, record, decision, too_large, shared.holds.max(), &nothing)? else { return Ok(()) };
    let ms = held.since.elapsed().as_millis();
    let status_changed = edit.status.is_some_and(|status| status != answer.status);
    if let Some(status) = edit.status {
        answer.status = status;
    }
    // A response without a body has none to frame, whatever its lines say of a length.
    let mut none = None;
    let body = if answer.bodiless { &mut none } else { &mut *whole };
    let Edited { lines: lines_changed, body: body_changed, framing_kept } = edit_message(&mut answer.headers, body, edit.headers, edit.body, held.decoded, h2);
    if framing_kept {
        record.note(&framing_kept_note(&held.rule, Phase::Response));
    }
    let what = changes(&[("the status", status_changed), ("the headers", lines_changed), ("the body", body_changed)]);
    record.note(&match what.is_empty() {
        true => format!("{}: held at the response for {ms} ms, resumed unchanged (the edit changed nothing)", held.rule),
        false => format!("{}: held at the response for {ms} ms, resumed with changes to {what}", held.rule),
    });
    if body_changed {
        if let Some(coding) = held.decoded {
            record.note(&decoded_note(&held.rule, Phase::Response, coding));
        }
        answer.body_changed = true;
        record.delivered_body(whole.as_deref().unwrap_or_default());
    }
    answer.record_delivered(record);
    Ok(())
}
