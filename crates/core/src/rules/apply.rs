//! The two places where the rules meet an exchange: [`request`], before a request leaves,
//! and [`response`], before a response head is delivered. The HTTP/1 path
//! (`listener.rs`), the HTTP/2 path (`h2_inbound.rs`) and the proxy's own requests
//! (`replay.rs`) all pass through these two and through nothing else of the rules.
//!
//! With no rule switched on [`request`] answers [`Request::Untouched`] before anything is
//! copied or compared, and the caller goes on with what it had: the proxy is then, byte for
//! byte, the proxy without rules.
//!
//! The rule set is taken once per exchange, in [`request`], and kept with it ([`Ruled`]):
//! the response is judged by the rules its request left under, whatever was set meanwhile.

use std::sync::Arc;

use super::{Active, Canned, Incoming, Outgoing, RequestVerdict};
use crate::http1::Header;
use crate::listener::Shared;
use crate::session::ExchangeWriter;

/// A request the rules let go on, and the rule set it goes on under.
pub(crate) struct Ruled {
    active: Arc<Active>,
    /// The request as it leaves.
    pub out: Outgoing,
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
            if out.method != method || out.url != url || out.headers != headers {
                record.sent(&out.method, &out.url, out.headers.clone());
            }
            Request::Forward(Box::new(Ruled { active, out }))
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

/// Records the response head as the site sent it (`status`, `headers`), asks the rules
/// about it, and returns the head to deliver when that differs from the site's (it is then
/// on the record as `delivered`). `None`: deliver the site's.
pub(crate) fn response(ruled: Option<&Ruled>, record: &mut ExchangeWriter, status: u16, headers: &[Header]) -> Option<Incoming> {
    let Some(ruled) = ruled else {
        record.response_head(status, headers.to_vec());
        return None;
    };
    let mut incoming = Incoming { status, headers: headers.to_vec(), applied: Vec::new() };
    // A breakpoint holds nothing before stage 4, task 4.
    let _ = ruled.active.on_response(&ruled.out, &mut incoming);
    record.rules(&incoming.applied);
    let changed = incoming.status != status || incoming.headers != headers;
    if changed {
        record.delivered(incoming.status, incoming.headers.clone());
    }
    // Last: this writes the record to disk, with what was just said in it.
    record.response_head(status, headers.to_vec());
    changed.then_some(incoming)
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
