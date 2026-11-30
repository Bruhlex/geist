//! Breakpoints: exchanges that wait for somebody to look at them.
//!
//! A breakpoint rule that matches holds its exchange at the request (before anything of it
//! has left for the site), at the response (before anything of it has reached the client),
//! or at both. While it is held it is in [`Holds`], with its head and — when it could be
//! read whole — its body, for whoever asks ([`Holds::list`]); and it stays there until it
//! is resumed, as it is or changed ([`Holds::resume`]), aborted ([`Holds::abort`]), until
//! nobody has answered for the timeout ([`BREAKPOINT_TIMEOUT`]; it then goes on unchanged),
//! until its client goes away, or until the proxy stops ([`Holds::release_all`]).
//!
//! No more than [`MAX_HELD`] exchanges are held at once: one that matches a breakpoint
//! beyond that passes as it is, and its record says so.
//!
//! Every hold is in the index, at its beginning and at its end:
//! `{"kind":"breakpoint","seq":12,"id":7,"phase":"request","event":"hit"}`, then one of
//! `resumed` (as it was), `edited` (with changes), `aborted` (by the command, or by its
//! client going away) or `timeout`. An exchange that is not recorded has no lines.
//!
//! What waits is the task of the exchange, and nothing else: no lock is held and no
//! thread is blocked, so that a stop — which ends every task — is never kept waiting by a
//! held exchange.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::http1::Header;
use crate::session::Session;

/// How long an exchange is held when nobody answers; then it goes on as it is.
pub const BREAKPOINT_TIMEOUT: Duration = Duration::from_secs(300);

/// How many exchanges are held at once. Further ones pass, with a note.
pub const MAX_HELD: usize = 64;

/// Where an exchange is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Before the request leaves: the site has seen nothing of it.
    Request,
    /// Before the response is delivered: the client has seen nothing of it.
    Response,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Request => "request",
            Phase::Response => "response",
        }
    }
}

/// The head that is held: a request's method, URL and lines, or a response's status and
/// lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldHead {
    /// The request's, at either phase.
    pub method: String,
    pub url: String,
    /// The response's; `None` at the request.
    pub status: Option<u16>,
    /// Of what is held: the request's lines at the request, the response's at the response.
    pub headers: Vec<Header>,
}

fn headers_json(headers: &[Header]) -> Value {
    headers
        .iter()
        .map(|h| match std::str::from_utf8(&h.value) {
            Ok(text) => json!([h.name, text]),
            Err(_) => json!([h.name, {"base64": BASE64.encode(&h.value)}]),
        })
        .collect()
}

/// A change to what is held. What is `None` stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Edit {
    /// At the request only.
    pub method: Option<String>,
    /// At the request only. Absolute.
    pub url: Option<String>,
    /// At the response only.
    pub status: Option<u16>,
    /// All the lines of the head, in the order they are to go in.
    pub headers: Option<Vec<Header>>,
    /// The body, without any content coding when the held one was shown decoded.
    pub body: Option<Vec<u8>>,
}

impl Edit {
    /// The `edit` of the control socket's `resume`:
    /// `{"method","url","status","headers":[["n","v"]],"body_b64"}`, every field optional,
    /// `null` like absent. A header value that is not text is `{"base64":"…"}`.
    pub fn from_json(edit: &Value) -> Result<Edit, String> {
        let Some(object) = edit.as_object() else {
            return Err("the edit must be an object with any of \"method\", \"url\", \"status\", \"headers\" and \"body_b64\"".to_string());
        };
        if let Some(unknown) = object.keys().find(|key| !["method", "url", "status", "headers", "body_b64"].contains(&key.as_str())) {
            return Err(format!("the edit has an unknown field {unknown:?}: it can have \"method\", \"url\", \"status\", \"headers\" and \"body_b64\""));
        }
        let text = |key: &str| match &edit[key] {
            Value::Null => Ok(None),
            Value::String(text) => Ok(Some(text.clone())),
            other => Err(format!("the edit's \"{key}\" must be a string, not {other}")),
        };
        let status = match &edit["status"] {
            Value::Null => None,
            other => Some(other.as_u64().and_then(|status| u16::try_from(status).ok()).ok_or(format!("the edit's \"status\" must be a number such as 200, not {other}"))?),
        };
        let malformed = || "the edit's \"headers\" must be a list of [name, value] pairs".to_string();
        let headers = match &edit["headers"] {
            Value::Null => None,
            Value::Array(pairs) => {
                let mut headers = Vec::with_capacity(pairs.len());
                for pair in pairs {
                    let (Some(name), Some(value), Some(2)) = (pair[0].as_str(), pair.get(1), pair.as_array().map(Vec::len)) else { return Err(malformed()) };
                    let value = match (value.as_str(), value["base64"].as_str()) {
                        (Some(text), _) => text.as_bytes().to_vec(),
                        (None, Some(encoded)) => BASE64.decode(encoded).map_err(|e| format!("the edit's \"headers\": the base64 value of {name:?} cannot be read ({e})"))?,
                        (None, None) => return Err(malformed()),
                    };
                    headers.push(Header { name: name.to_string(), value });
                }
                Some(headers)
            }
            _ => return Err(malformed()),
        };
        let body = match &edit["body_b64"] {
            Value::Null => None,
            Value::String(encoded) => Some(BASE64.decode(encoded).map_err(|e| format!("the edit's \"body_b64\" is not base64 ({e})"))?),
            _ => return Err("the edit's \"body_b64\" must be a base64 string or null".to_string()),
        };
        Ok(Edit { method: text("method")?, url: text("url")?, status, headers, body })
    }

    /// Whether the edit names nothing: resuming with it is resuming unchanged.
    pub fn is_empty(&self) -> bool {
        *self == Edit::default()
    }

    /// Whether this edit can be made to `held`; the error says what cannot.
    pub fn check(&self, held: &Held) -> Result<(), String> {
        let token = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        match held.phase {
            Phase::Request => {
                if self.status.is_some() {
                    return Err("a request has no status: at the request the edit can have \"method\", \"url\", \"headers\" and \"body_b64\"".to_string());
                }
                if let Some(method) = &self.method
                    && (!token(method) || method.eq_ignore_ascii_case("CONNECT"))
                {
                    return Err(format!("method {method:?} is not a method a request can be sent with: a word such as GET or POST"));
                }
                if let Some(url) = &self.url
                    && !super::rewrite::is_request_url(url)
                {
                    return Err(format!("URL {url:?} is not one a request can go to: an absolute http:// or https:// URL with a host is needed"));
                }
            }
            Phase::Response => {
                if self.method.is_some() || self.url.is_some() {
                    return Err("the request has left: at the response the edit can have \"status\", \"headers\" and \"body_b64\"".to_string());
                }
                if let Some(status) = self.status
                    && !(200..=599).contains(&status)
                {
                    return Err(format!("status {status} is not one a final response can have (200 to 599)"));
                }
            }
        }
        if let Some(headers) = &self.headers {
            // Pseudo-headers are lines only where the held head has them (an HTTP/2
            // request), and even there an edit does not decide them: the held ones go on
            // first, as they were, saying what method and URL say.
            let pseudo_ok = held.phase == Phase::Request && held.head.headers.iter().any(|h| h.name.starts_with(':'));
            for h in headers {
                let name_ok = token(&h.name) || (pseudo_ok && h.name.strip_prefix(':').is_some_and(token));
                if !name_ok {
                    return Err(format!("header name {:?} cannot be sent: a name is letters, digits and - _ . ~ ! # $ % & ' * + ^ ` |", h.name));
                }
                if h.value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                    return Err(format!("the value of header {:?} holds a line break or a NUL, which no head can carry", h.name));
                }
            }
            if held.body_too_large {
                let framing = |headers: &[Header]| {
                    headers.iter().filter(|h| ["content-length", "transfer-encoding", "content-encoding"].iter().any(|name| h.name.eq_ignore_ascii_case(name))).map(|h| (h.name.to_ascii_lowercase(), h.value.clone())).collect::<Vec<_>>()
                };
                if framing(headers) != framing(&held.head.headers) {
                    return Err("the body is larger than the proxy takes into memory and goes on as it came: content-length, transfer-encoding and content-encoding must stay as they are".to_string());
                }
            }
        }
        if self.body.is_some() {
            if held.body_too_large {
                return Err("the body is larger than the proxy takes into memory and goes on as it came: it cannot be replaced".to_string());
            }
            if !held.takes_body {
                return Err("this response has no body by what it is (the answer to a HEAD, a 204, a 304): it cannot be given one".to_string());
            }
        }
        Ok(())
    }
}

/// What became of a held exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// It goes on: as it is, or with this change.
    Resume(Option<Edit>),
    /// It ends here: nothing more of it is sent anywhere.
    Abort,
    /// Nobody answered for the timeout: it goes on as it is.
    TimedOut,
    /// It was not held at all: [`MAX_HELD`] exchanges were held already (`full`), or the
    /// proxy is stopping.
    NotHeld { full: bool },
}

/// An exchange about to be held: what [`Holds::list`] will show of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    /// The exchange's number; `0` when it is not recorded.
    pub seq: u64,
    pub phase: Phase,
    /// The breakpoint that holds it: `breakpoints#N`.
    pub rule: String,
    pub head: HeldHead,
    /// The body, when it was read whole — without its content coding when `decoded_from`
    /// names one. `None`: there is none, or it was too large.
    pub body: Option<Vec<u8>>,
    /// The body was larger than is taken into memory: it goes on as it came.
    pub body_too_large: bool,
    /// The content coding `body` was decoded from.
    pub decoded_from: Option<&'static str>,
    /// Whether an edit may give the exchange a body.
    pub takes_body: bool,
}

/// An exchange that is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// What it is resumed or aborted by. Counted from 1, never used twice in a run.
    pub id: u64,
    pub seq: u64,
    pub phase: Phase,
    pub rule: String,
    /// When it was held (RFC 3339, as the index tells time).
    pub since: String,
    pub head: HeldHead,
    /// Shared, not copied: listing what is held hands the same bytes on.
    pub body: Option<Arc<[u8]>>,
    pub body_too_large: bool,
    pub decoded_from: Option<&'static str>,
    pub takes_body: bool,
}

impl Held {
    /// As `{"cmd":"breakpoints","op":"list"}` answers:
    /// `{"id","seq","phase","since","head":{…},"body_length":N|null,"body_too_large":false}`
    /// and beside them the breakpoint (`rule`), the request the exchange is (`method`,
    /// `url`) and, when the body is shown decoded, the coding it came under
    /// (`body_decoded_from`). `head` is what an edit can change: at the request
    /// `{"method","url","headers"}`, at the response `{"status","headers"}`; with
    /// `body_b64` beside it, it is an `edit`. The body itself is not in the list (it is
    /// asked for every two seconds while anything is held, and a body may be megabytes):
    /// `body_length` is how long it is, `null` when there is none or it was too large to
    /// hold; [`Held::body_json`] is the body.
    pub fn to_json(&self) -> Value {
        let head = match self.phase {
            Phase::Request => json!({"method": self.head.method, "url": self.head.url, "headers": headers_json(&self.head.headers)}),
            Phase::Response => json!({"status": self.head.status, "headers": headers_json(&self.head.headers)}),
        };
        json!({
            "id": self.id,
            "seq": self.seq,
            "phase": self.phase.as_str(),
            "since": self.since,
            "head": head,
            "body_length": self.body.as_ref().map(|body| body.len()),
            "body_too_large": self.body_too_large,
            "rule": self.rule,
            "method": self.head.method,
            "url": self.head.url,
            "body_decoded_from": self.decoded_from,
        })
    }

    /// As `{"cmd":"breakpoints","op":"body","id":7}` answers:
    /// `{"id","body_b64":"…"|null,"body_too_large":false,"body_decoded_from":null|"gzip"}`.
    pub fn body_json(&self) -> Value {
        json!({
            "id": self.id,
            "body_b64": self.body.as_ref().map(|body| BASE64.encode(body)),
            "body_too_large": self.body_too_large,
            "body_decoded_from": self.decoded_from,
        })
    }
}

struct Entry {
    held: Held,
    answer: oneshot::Sender<Decision>,
}

#[derive(Default)]
struct State {
    last_id: u64,
    held: BTreeMap<u64, Entry>,
    /// The proxy is stopping: nothing is held any more.
    closed: bool,
}

/// `{"kind":"breakpoint","seq":12,"id":7,"phase":"request","event":"hit"}`.
#[derive(Serialize)]
struct Line<'a> {
    kind: &'a str,
    seq: u64,
    id: u64,
    phase: &'a str,
    event: &'a str,
}

/// The exchanges that are held, of one proxy.
pub struct Holds {
    session: Arc<Session>,
    timeout: Duration,
    max: usize,
    state: Mutex<State>,
}

/// Takes a hold off the list when the task that waits in it ends without an answer: its
/// client went away, or the proxy stopped.
struct Waiting<'a> {
    holds: &'a Holds,
    id: u64,
    seq: u64,
    phase: Phase,
    answered: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        let mut state = self.holds.lock();
        // Not there any more: it was answered in the same moment, and that is on record.
        if state.held.remove(&self.id).is_some() {
            self.holds.line(self.seq, self.id, self.phase, "aborted");
        }
    }
}

impl Holds {
    pub fn new(session: Arc<Session>, timeout: Duration) -> Holds {
        Holds::with_max(session, timeout, MAX_HELD)
    }

    pub(crate) fn with_max(session: Arc<Session>, timeout: Duration, max: usize) -> Holds {
        Holds { session, timeout, max, state: Mutex::new(State::default()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How long an exchange is held when nobody answers.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// How many exchanges are held at once.
    pub fn max(&self) -> usize {
        self.max
    }

    /// One line of the index for a hold of a recorded exchange. Called with the state
    /// locked, so that the lines of one hold are in the order of what happened to it.
    fn line(&self, seq: u64, id: u64, phase: Phase, event: &str) {
        if seq != 0 {
            let _ = self.session.append(&Line { kind: "breakpoint", seq, id, phase: phase.as_str(), event }, false);
        }
    }

    /// Holds an exchange until somebody decides what becomes of it, or the timeout does.
    /// `body` is its body when that was read whole. Dropping the future (the exchange's
    /// task ended: its client went away) takes it off the list, as aborted.
    pub async fn hold(&self, seq: u64, phase: Phase, head: HeldHead, body: Option<Vec<u8>>) -> Decision {
        self.hold_as(Holding { seq, phase, rule: String::new(), head, body, body_too_large: false, decoded_from: None, takes_body: true }).await
    }

    /// [`Holds::hold`], with everything that is shown of the exchange said.
    pub async fn hold_as(&self, holding: Holding) -> Decision {
        let Holding { seq, phase, rule, head, body, body_too_large, decoded_from, takes_body } = holding;
        let (id, mut answer) = {
            let mut state = self.lock();
            if state.closed || state.held.len() >= self.max {
                return Decision::NotHeld { full: !state.closed };
            }
            state.last_id += 1;
            let id = state.last_id;
            let (tx, rx) = oneshot::channel();
            let since = crate::render::index_time(self.session.now());
            let body = body.map(Arc::from);
            state.held.insert(id, Entry { held: Held { id, seq, phase, rule, since, head, body, body_too_large, decoded_from, takes_body }, answer: tx });
            self.line(seq, id, phase, "hit");
            (id, rx)
        };
        let mut waiting = Waiting { holds: self, id, seq, phase, answered: false };
        let decision = match tokio::time::timeout(self.timeout, &mut answer).await {
            Ok(Ok(decision)) => decision,
            // Whoever takes an entry off the list answers it: this is not reached.
            Ok(Err(_)) => Decision::Resume(None),
            Err(_) => {
                let mut state = self.lock();
                match state.held.remove(&id) {
                    Some(_) => {
                        self.line(seq, id, phase, "timeout");
                        Decision::TimedOut
                    }
                    // Answered in the moment the time ran out: the answer counts.
                    None => answer.try_recv().unwrap_or(Decision::Resume(None)),
                }
            }
        };
        waiting.answered = true;
        decision
    }

    /// The exchanges that are held now, the one held longest first. Their bodies are
    /// shared with the holds, not copied: the lock is held for no longer than it takes to
    /// count references.
    pub fn list(&self) -> Vec<Held> {
        self.lock().held.values().map(|entry| entry.held.clone()).collect()
    }

    /// What is held under `id`, when anything is.
    pub fn get(&self, id: u64) -> Option<Held> {
        self.lock().held.get(&id).map(|entry| entry.held.clone())
    }

    /// Lets held exchange `id` go on, with `edit` when one is given. False when nothing is
    /// held under that id, or the edit cannot be made (see [`Holds::resume_checked`]).
    pub fn resume(&self, id: u64, edit: Option<Edit>) -> bool {
        self.resume_checked(id, edit).is_ok()
    }

    /// [`Holds::resume`], saying why not. An edit that cannot be made — a method at the
    /// response, a header that cannot be sent, a body for an exchange whose body was too
    /// large to be held — changes nothing: the exchange stays held.
    pub fn resume_checked(&self, id: u64, edit: Option<Edit>) -> Result<(), String> {
        let edit = edit.filter(|edit| !edit.is_empty());
        let mut state = self.lock();
        let Some(entry) = state.held.get(&id) else { return Err(Holds::none(id)) };
        if let Some(edit) = &edit {
            edit.check(&entry.held).map_err(|why| format!("{why}; exchange {} is still held", entry.held.seq))?;
        }
        let Some(entry) = state.held.remove(&id) else { return Err(Holds::none(id)) };
        self.line(entry.held.seq, id, entry.held.phase, if edit.is_some() { "edited" } else { "resumed" });
        // Nobody waiting any more is its client gone in this moment: nothing to tell.
        let _ = entry.answer.send(Decision::Resume(edit));
        Ok(())
    }

    fn none(id: u64) -> String {
        format!("nothing is held under id {id}: it was resumed or aborted already, its time ran out, or its client went away (`breakpoints list` shows what is held)")
    }

    /// Ends held exchange `id`: nothing more of it is sent anywhere. False when nothing is
    /// held under that id.
    pub fn abort(&self, id: u64) -> bool {
        let mut state = self.lock();
        let Some(entry) = state.held.remove(&id) else { return false };
        self.line(entry.held.seq, id, entry.held.phase, "aborted");
        let _ = entry.answer.send(Decision::Abort);
        true
    }

    /// Lets every held exchange go on as it is, and holds none from now on: the proxy is
    /// stopping. Nothing here waits for anything.
    pub fn release_all(&self) {
        let mut state = self.lock();
        state.closed = true;
        for (id, entry) in std::mem::take(&mut state.held) {
            self.line(entry.held.seq, id, entry.held.phase, "resumed");
            let _ = entry.answer.send(Decision::Resume(None));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holds(timeout: Duration, max: usize) -> (tempfile::TempDir, Arc<Holds>) {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::create(&dir.path().join("s")).unwrap();
        (dir, Arc::new(Holds::with_max(session, timeout, max)))
    }

    fn head() -> HeldHead {
        HeldHead { method: "GET".into(), url: "http://a.test/x".into(), status: None, headers: vec![Header::new("Host", b"a.test")] }
    }

    fn lines(dir: &tempfile::TempDir) -> Vec<String> {
        std::fs::read_to_string(dir.path().join("s/index.jsonl")).unwrap().lines().map(str::to_string).collect()
    }

    async fn held(holds: &Holds, n: usize) -> Vec<Held> {
        for _ in 0..500 {
            let list = holds.list();
            if list.len() == n {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("{} are held, not {n}", holds.list().len());
    }

    #[tokio::test]
    async fn a_hold_waits_for_its_answer_and_says_so_in_the_index() {
        let (dir, holds) = holds(Duration::from_secs(30), 4);
        let spawn = |seq: u64, phase: Phase| {
            let holds = holds.clone();
            tokio::spawn(async move { holds.hold(seq, phase, head(), Some(b"body".to_vec())).await })
        };
        let first = spawn(11, Phase::Request);
        let list = held(&holds, 1).await;
        assert_eq!((list[0].id, list[0].seq, list[0].phase, list[0].body.as_deref()), (1, 11, Phase::Request, Some(&b"body"[..])));
        assert!(!first.is_finished());
        assert!(holds.resume(1, None));
        assert_eq!(first.await.unwrap(), Decision::Resume(None));
        assert!(holds.list().is_empty());
        // Gone is gone: a second answer finds nothing, and neither does one for no id.
        assert!(!holds.resume(1, None) && !holds.abort(1) && !holds.abort(99));

        let second = spawn(12, Phase::Request);
        held(&holds, 1).await;
        let edit = Edit { url: Some("http://a.test/y".into()), ..Edit::default() };
        // An edit that cannot be made leaves the exchange held.
        let wrong = Edit { status: Some(200), ..Edit::default() };
        let error = holds.resume_checked(2, Some(wrong)).unwrap_err();
        assert!(error.contains("a request has no status") && error.contains("still held"), "{error}");
        assert_eq!(holds.list().len(), 1);
        assert!(holds.resume(2, Some(edit.clone())));
        assert_eq!(second.await.unwrap(), Decision::Resume(Some(edit)));

        let third = spawn(13, Phase::Response);
        held(&holds, 1).await;
        assert!(holds.abort(3));
        assert_eq!(third.await.unwrap(), Decision::Abort);
        // An edit that names nothing is no edit.
        let fourth = spawn(14, Phase::Response);
        held(&holds, 1).await;
        assert!(holds.resume(4, Some(Edit::default())));
        assert_eq!(fourth.await.unwrap(), Decision::Resume(None));

        assert_eq!(
            lines(&dir),
            [
                r#"{"kind":"breakpoint","seq":11,"id":1,"phase":"request","event":"hit"}"#,
                r#"{"kind":"breakpoint","seq":11,"id":1,"phase":"request","event":"resumed"}"#,
                r#"{"kind":"breakpoint","seq":12,"id":2,"phase":"request","event":"hit"}"#,
                r#"{"kind":"breakpoint","seq":12,"id":2,"phase":"request","event":"edited"}"#,
                r#"{"kind":"breakpoint","seq":13,"id":3,"phase":"response","event":"hit"}"#,
                r#"{"kind":"breakpoint","seq":13,"id":3,"phase":"response","event":"aborted"}"#,
                r#"{"kind":"breakpoint","seq":14,"id":4,"phase":"response","event":"hit"}"#,
                r#"{"kind":"breakpoint","seq":14,"id":4,"phase":"response","event":"resumed"}"#,
            ]
        );
    }

    #[tokio::test]
    async fn time_a_full_list_a_dropped_task_and_a_stop_all_end_a_hold() {
        // Nobody answers: it goes on by itself.
        let (dir, quick) = holds(Duration::from_millis(40), 4);
        let began = std::time::Instant::now();
        assert_eq!(quick.hold(1, Phase::Request, head(), None).await, Decision::TimedOut);
        assert!(began.elapsed() >= Duration::from_millis(40) && quick.list().is_empty());
        assert!(lines(&dir)[1].ends_with(r#""event":"timeout"}"#), "{:?}", lines(&dir));

        // Beyond the most that are held, an exchange is not held.
        let (dir, holds) = holds(Duration::from_secs(30), 2);
        let waiting: Vec<_> = (1..=2u64)
            .map(|seq| {
                let holds = holds.clone();
                tokio::spawn(async move { holds.hold(seq, Phase::Request, head(), None).await })
            })
            .collect();
        held(&holds, 2).await;
        assert_eq!(holds.hold(3, Phase::Request, head(), None).await, Decision::NotHeld { full: true });
        assert_eq!(lines(&dir).len(), 2, "an exchange that was not held has no line");

        // The task of a held exchange ends (its client went away): the hold is gone.
        let mut waiting = waiting.into_iter();
        waiting.next().unwrap().abort();
        let list = held(&holds, 1).await;
        assert_eq!(list[0].seq, 2);
        assert!(lines(&dir).iter().any(|line| line.contains(r#""seq":1,"#) && line.ends_with(r#""event":"aborted"}"#)), "{:?}", lines(&dir));

        // A stop lets everything go on, at once, and nothing is held afterwards.
        holds.release_all();
        assert_eq!(waiting.next().unwrap().await.unwrap(), Decision::Resume(None));
        assert!(holds.list().is_empty());
        assert_eq!(holds.hold(4, Phase::Request, head(), None).await, Decision::NotHeld { full: false });
        assert!(lines(&dir).iter().any(|line| line.contains(r#""seq":2,"#) && line.ends_with(r#""event":"resumed"}"#)), "{:?}", lines(&dir));
        // An exchange that is not recorded (no number) is held without a line.
        let (dir, holds) = holds_unrecorded();
        let task = {
            let holds = holds.clone();
            tokio::spawn(async move { holds.hold(0, Phase::Request, head(), None).await })
        };
        held(&holds, 1).await;
        assert!(holds.abort(1));
        assert_eq!(task.await.unwrap(), Decision::Abort);
        assert!(lines(&dir).is_empty());
    }

    fn holds_unrecorded() -> (tempfile::TempDir, Arc<Holds>) {
        holds(Duration::from_secs(30), 4)
    }

    #[test]
    fn an_edit_is_read_strictly_and_checked_against_what_is_held() {
        let edit = Edit::from_json(&json!({"method": "POST", "url": "http://a.test/y", "headers": [["Host", "a.test"], ["X-Bin", {"base64": "/w=="}]], "body_b64": "aGk="})).unwrap();
        assert_eq!(edit, Edit { method: Some("POST".into()), url: Some("http://a.test/y".into()), status: None, headers: Some(vec![Header::new("Host", b"a.test"), Header::new("X-Bin", b"\xff")]), body: Some(b"hi".to_vec()) });
        assert!(Edit::from_json(&json!({})).unwrap().is_empty() && Edit::from_json(&json!({"status": null, "body_b64": null})).unwrap().is_empty());
        for (bad, said) in [
            (json!("x"), "must be an object"),
            (json!({"staus": 200}), "unknown field"),
            (json!({"status": "200"}), "\"status\""),
            (json!({"headers": [["a"]]}), "pairs"),
            (json!({"headers": {"a": "b"}}), "pairs"),
            (json!({"body_b64": "***"}), "base64"),
            (json!({"method": 7}), "\"method\""),
        ] {
            let error = Edit::from_json(&bad).unwrap_err();
            assert!(error.contains(said), "{bad}: {error}");
        }

        let held = |phase: Phase, takes_body: bool, too_large: bool| Held {
            id: 1,
            seq: 1,
            phase,
            rule: "breakpoints#0".into(),
            since: String::new(),
            head: HeldHead { method: "GET".into(), url: "http://a.test/".into(), status: (phase == Phase::Response).then_some(200), headers: vec![Header::new("Content-Length", b"9")] },
            body: None,
            body_too_large: too_large,
            decoded_from: None,
            takes_body,
        };
        let request = held(Phase::Request, true, false);
        let response = held(Phase::Response, true, false);
        let only = |edit: Value| Edit::from_json(&edit).unwrap();
        assert_eq!(edit.check(&request), Ok(()));
        for (edit, held, said) in [
            (only(json!({"status": 200})), &request, "no status"),
            (only(json!({"method": "GET /"})), &request, "method"),
            (only(json!({"method": "connect"})), &request, "method"),
            (only(json!({"url": "/relative"})), &request, "URL"),
            (only(json!({"url": "http://a.test/x y"})), &request, "URL"),
            (only(json!({"headers": [["a b", "c"]]})), &request, "header name"),
            (only(json!({"headers": [[":path", "/x"]]})), &request, "header name"),
            (only(json!({"headers": [["a", "b\r\nc: d"]]})), &request, "line break"),
            (only(json!({"method": "GET"})), &response, "has left"),
            (only(json!({"url": "http://a.test/"})), &response, "has left"),
            (only(json!({"status": 99})), &response, "status 99"),
            (only(json!({"status": 600})), &response, "status 600"),
            (only(json!({"body_b64": "aGk="})), &held(Phase::Response, false, false), "no body"),
            (only(json!({"body_b64": "aGk="})), &held(Phase::Response, false, true), "cannot be replaced"),
            (only(json!({"headers": [["Content-Length", "10"]]})), &held(Phase::Request, false, true), "must stay"),
        ] {
            let error = edit.check(held).expect_err(&format!("{edit:?} passed"));
            assert!(error.contains(said), "{edit:?}: {error}");
        }
        assert_eq!(only(json!({"status": 404, "headers": [["x", "y"]], "body_b64": ""})).check(&response), Ok(()));
        assert_eq!(only(json!({"headers": [["content-length", "9"], ["X-New", "1"]]})).check(&held(Phase::Request, false, true)), Ok(()));
        // What is listed of a hold: the head as an edit takes it, the body's length beside
        // it; the body by itself.
        let mut shown = held(Phase::Response, true, false);
        shown.body = Some(Arc::from(&b"hi"[..]));
        shown.decoded_from = Some("gzip");
        let json = shown.to_json();
        assert_eq!(json["head"], json!({"status": 200, "headers": [["Content-Length", "9"]]}));
        assert_eq!((&json["id"], &json["phase"], &json["body_length"], &json["body_too_large"], &json["body_decoded_from"]), (&json!(1), &json!("response"), &json!(2), &json!(false), &json!("gzip")));
        assert!(json.get("body_b64").is_none(), "{json}");
        assert_eq!(shown.body_json(), json!({"id": 1, "body_b64": "aGk=", "body_too_large": false, "body_decoded_from": "gzip"}));
        assert_eq!(Edit::from_json(&json["head"]).unwrap().check(&shown), Ok(()));
        assert_eq!(held(Phase::Request, true, false).to_json()["head"], json!({"method": "GET", "url": "http://a.test/", "headers": [["Content-Length", "9"]]}));
    }
}
