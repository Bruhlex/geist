//! What the window asks a proxy to do: send a draft, repeat recorded exchanges.
//!
//! The window asks as the command line does, over the proxy's control socket (`compose`,
//! `repeat`), its own proxy included. Every such question is asked on a worker thread:
//! `repeat` answers only when the last of its repetitions has begun, a body may be a large
//! file, and the window must never wait. A worker hands back what came of it ([`Done`]) and
//! wakes the window, which takes it at the start of its next frame
//! ([`WinState::take_done`]).
//!
//! What was sent is an ordinary exchange of the session: the answer pane of a draft and
//! the list follow it by its number through the session's files, as they follow any other.
//!
//! **Without a proxy** (a session that is only read, a proxy that has stopped) there is
//! nobody to ask. The window then gets one first ([`Launcher`]: the proxy that is running
//! on the usual port, else one of its own) and says so; from then on it shows that proxy's
//! session. A repeat out of the session that was open becomes a composed request there:
//! `repeat` knows only the running proxy's own exchanges.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use serde_json::{Value, json};
use geist_core::session::Session;
use geist_core::{RunningProxy, control};

use crate::compose::draft::Draft;
use crate::compose::{Answer, AnswerState, OpenDraft, now};
use crate::detail::Waker;
use crate::window::{RunState, Screen, WinState, summary};

/// Gets the window a proxy when it has none. Called on a worker thread.
pub type Launcher = Arc<dyn Fn() -> io::Result<Launched> + Send + Sync>;

pub enum Launched {
    /// A proxy of the window's own, and the runtime it runs on.
    Own(RunningProxy, tokio::runtime::Runtime),
    /// A proxy that was running already, by its control socket.
    Attached(PathBuf),
}

/// What is to be done once the window has a proxy.
pub enum Pending {
    /// Send the open draft of this number.
    Send(u64),
    /// Send these requests (`compose`'s `request`), in order: recorded exchanges of the
    /// session that was open, sent again.
    Compose(Vec<Value>),
}

/// What a worker hands back.
pub enum Done {
    Sent {
        /// The open draft it was sent from, and the draft as it was sent.
        draft: u64,
        snapshot: Box<Draft>,
        session: PathBuf,
        said: Option<String>,
        /// The new exchange's number, or why nothing was sent.
        result: Result<u64, String>,
    },
    /// The new exchanges in the order they began; with an error, those that had begun
    /// before it.
    Repeated { began: Vec<u64>, error: Option<String> },
    Launched { result: io::Result<Launched>, then: Pending },
}

/// The window's workers and what they have handed back.
pub struct Jobs {
    send: Sender<Done>,
    done: Receiver<Done>,
    pub waker: Option<Waker>,
}

impl Default for Jobs {
    fn default() -> Self {
        let (send, done) = channel();
        Jobs { send, done, waker: None }
    }
}

impl Jobs {
    /// Runs `job` on a thread of its own; what it returns is taken by the window when it
    /// next wakes.
    fn run(&self, job: impl FnOnce() -> Done + Send + 'static) {
        let (send, waker) = (self.send.clone(), self.waker.clone());
        let spawned = std::thread::Builder::new().name("geist-ask".into()).spawn(move || {
            let _ = send.send(job());
            if let Some(wake) = waker {
                wake();
            }
        });
        // Without a thread nothing is asked; the window says nothing came of it.
        let _ = spawned;
    }
}

/// Asks the proxy on `control` and returns its reply, or its error in its own words.
fn ask(control: &Path, command: &Value) -> Result<Value, String> {
    match control::request_json(control, command) {
        Ok(reply) if reply["ok"] == true => Ok(reply),
        Ok(reply) => Err(reply["error"].as_str().unwrap_or("the proxy refused and gave no reason").to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Sends `request` (`compose`'s) and returns the new exchange's number.
fn compose(control: &Path, request: Value, identity: Option<String>, from: Option<u64>) -> Result<u64, String> {
    let reply = ask(control, &json!({"cmd": "compose", "request": request, "identity": identity, "from": from}))?;
    reply["seq"].as_u64().ok_or_else(|| format!("the proxy's answer names no exchange: {reply}"))
}

impl WinState {
    /// The proxy that can be asked: its control socket and its session.
    pub fn proxy(&self) -> Option<(PathBuf, PathBuf)> {
        match self.run_state() {
            RunState::Recording | RunState::Paused => self.feed.control().map(|control| (control.to_path_buf(), self.model.dir().to_path_buf())),
            RunState::Stopped | RunState::ReadOnly | RunState::Idle => None,
        }
    }

    /// Sends the draft that is in front. The proxy is asked on a worker; the answer pane
    /// says "sending" until it has said which exchange it began, and follows that one.
    pub fn send_draft(&mut self) {
        let Some(open) = self.compose.current_mut() else { return };
        if matches!(open.answer, Some(Answer { state: AnswerState::Sending, .. })) {
            return;
        }
        if open.draft.assume_scheme() {
            open.refresh();
        }
        let id = open.draft.id;
        self.compose.notice.clear();
        self.compose.touch();
        match (self.proxy(), self.launcher.clone()) {
            (Some(_), _) => self.send_now(id),
            (None, Some(_)) => {
                self.set_answer(id, AnswerState::Sending, PathBuf::new(), None);
                self.launch(Pending::Send(id));
            }
            (None, None) => self.set_answer(id, AnswerState::Refused("No proxy is running here, so there is nobody to send this. Start `geist run` (or the window without a session directory) and send again.".into()), PathBuf::new(), None),
        }
    }

    fn set_answer(&mut self, id: u64, state: AnswerState, session: PathBuf, said: Option<String>) {
        if let Some(open) = self.compose.by_id(id) {
            open.answer = Some(Answer { state, session, said });
        }
    }

    /// Hands the draft `id` to the proxy that is running.
    fn send_now(&mut self, id: u64) {
        let Some((control, session)) = self.proxy() else { return };
        let Some(draft) = self.compose.by_id(id).map(|open| open.draft.clone()) else { return };
        let (identity, from, said) = draft.wire_identity(&session);
        self.set_answer(id, AnswerState::Sending, session.clone(), said.clone());
        self.jobs.run(move || {
            // A body that is a file is read here, not on the window's thread.
            let result = draft.to_request().and_then(|request| compose(&control, request.to_json(), identity, from));
            Done::Sent { draft: id, snapshot: Box::new(draft), session, said, result }
        });
    }

    /// Sends the requests of these exchanges again, in the order they were recorded in:
    /// each `count` times, at most `concurrency` of them in flight at once, `delay_ms`
    /// between one start and the next. The new exchanges are selected when they are there.
    pub fn repeat(&mut self, mut seqs: Vec<u64>, count: u32, concurrency: u32, delay_ms: u64) {
        seqs.sort_unstable();
        seqs.dedup();
        if seqs.is_empty() {
            return;
        }
        self.status.error.clear();
        if let Some((control, _)) = self.proxy() {
            self.jobs.run(move || {
                let mut began = Vec::new();
                for seq in seqs {
                    let reply = ask(&control, &json!({"cmd": "repeat", "seq": seq, "count": count, "concurrency": concurrency, "delay_ms": delay_ms}));
                    match reply {
                        Ok(reply) => began.extend(reply["seqs"].as_array().into_iter().flatten().filter_map(Value::as_u64)),
                        Err(error) => return Done::Repeated { began, error: Some(error) },
                    }
                }
                Done::Repeated { began, error: None }
            });
            return;
        }
        // Nobody to ask: a proxy first, and then these requests as composed ones, since a
        // repeat is of an exchange the running proxy recorded itself.
        if self.launcher.is_none() {
            self.status.error = "no proxy is running here: there is nobody to send this again".into();
            return;
        }
        let requests = Session::open(self.model.dir()).and_then(|reader| {
            let mut requests = Vec::new();
            for seq in &seqs {
                let raw = reader.raw(*seq).map_err(|e| io::Error::new(e.kind(), format!("exchange {seq} has no request on record to send again ({e})")))?;
                let body = match std::fs::read(reader.request_body_path(*seq)) {
                    Ok(body) => body,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => return Err(e),
                };
                let request = Draft::from_entry(&raw, &body).to_request().map_err(io::Error::other)?.to_json();
                requests.extend(std::iter::repeat_n(request, count.clamp(1, 1000) as usize));
            }
            Ok(requests)
        });
        match requests {
            Ok(requests) => self.launch(Pending::Compose(requests)),
            Err(e) => self.status.error = e.to_string(),
        }
    }

    /// Repeat, of what is selected in the list: once each, at once.
    pub fn repeat_selected(&mut self) {
        self.repeat(self.selection(), 1, 1, 0);
    }

    /// Opens the request of exchange `seq` as a draft in Compose.
    pub fn edit_in_compose(&mut self, seq: u64) {
        let dir = self.model.dir().to_path_buf();
        let made = Session::open(&dir).and_then(|reader| {
            let raw = reader.raw(seq)?;
            let body = match std::fs::read(reader.request_body_path(seq)) {
                Ok(body) => body,
                Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(e),
            };
            Ok(Draft::from_entry(&raw, &body))
        });
        match made {
            Ok(mut draft) => {
                draft.from_session = Some(dir);
                self.compose.open_draft(draft);
                self.screen = Screen::Compose;
                self.status.error.clear();
            }
            Err(e) => self.status.error = format!("exchange {seq} has no request on record to edit ({e})"),
        }
    }

    /// Goes to the list with exchange `seq` selected.
    pub fn show_in_traffic(&mut self, seq: u64) {
        self.screen = Screen::Traffic;
        self.select(Some(seq));
        self.reveal = true;
    }

    fn launch(&mut self, then: Pending) {
        let Some(launcher) = self.launcher.clone() else { return };
        self.jobs.run(move || Done::Launched { result: launcher(), then });
    }

    /// Shows the proxy a launcher got, in place of what was shown.
    fn adopt(&mut self, launched: Launched) -> io::Result<()> {
        let waker = self.jobs.waker.clone();
        let wake = move || {
            if let Some(wake) = &waker {
                wake();
            }
        };
        let (opened, how) = match launched {
            Launched::Own(running, runtime) => (WinState::own(running, runtime, wake)?, "Started a proxy on"),
            Launched::Attached(control) => (WinState::attached(&control, wake)?, "Using the proxy that is running on"),
        };
        self.replace_session(opened);
        self.compose.notice = format!("{how} {} to send this. The window now shows that proxy's session; the one that was open is still on disk (Menu, Open session…).", self.status.address);
        Ok(())
    }

    /// Takes what the workers have handed back. True when something changed.
    pub fn take_done(&mut self) -> bool {
        let mut changed = false;
        while let Ok(done) = self.jobs.done.try_recv() {
            changed = true;
            match done {
                Done::Sent { draft, snapshot, session, said, result } => match result {
                    Ok(seq) => {
                        self.compose.history.push(&snapshot, seq, &session, now());
                        self.compose.write_history();
                        self.set_answer(draft, AnswerState::Begun(seq), session, said);
                    }
                    Err(why) => self.set_answer(draft, AnswerState::Refused(why), session, None),
                },
                Done::Repeated { began, error } => {
                    if let Some(error) = error {
                        self.status.error = match began.len() {
                            0 => error,
                            n => format!("{error} ({n} had been sent before that)"),
                        };
                    }
                    self.select_when_there = began;
                }
                Done::Launched { result, then } => {
                    let adopted = result.and_then(|launched| self.adopt(launched));
                    match (adopted, then) {
                        (Ok(()), Pending::Send(id)) => self.send_now(id),
                        (Ok(()), Pending::Compose(requests)) => {
                            let Some((control, _)) = self.proxy() else { continue };
                            self.jobs.run(move || {
                                let mut began = Vec::new();
                                for request in requests {
                                    match compose(&control, request, None, None) {
                                        Ok(seq) => began.push(seq),
                                        Err(error) => return Done::Repeated { began, error: Some(error) },
                                    }
                                }
                                Done::Repeated { began, error: None }
                            });
                        }
                        (Err(e), Pending::Send(id)) => self.set_answer(id, AnswerState::Refused(format!("No proxy is running here, and none could be started to send this: {e}")), PathBuf::new(), None),
                        (Err(e), Pending::Compose(_)) => self.status.error = format!("no proxy is running here, and none could be started: {e}"),
                    }
                }
            }
        }
        // What a repeat made is selected once the list has it.
        if !self.select_when_there.is_empty() && self.select_when_there.iter().all(|seq| self.model.entry(*seq).is_some()) {
            let seqs = std::mem::take(&mut self.select_when_there);
            self.select_many(&seqs);
            self.reveal = true;
            changed = true;
        }
        changed |= self.note_outcomes();
        changed
    }

    /// Writes into the history how the requests of this session ended, once they have.
    fn note_outcomes(&mut self) -> bool {
        let mut noted = false;
        for sent in self.compose.history.sent.iter_mut().filter(|sent| sent.status.is_none() && sent.session == self.model.dir()) {
            if let Some(entry) = self.model.entry(sent.seq).filter(|entry| !entry.in_flight) {
                // 0: it ended without an answer.
                sent.status = Some(entry.status.unwrap_or(0));
                noted = true;
            }
        }
        if noted {
            self.compose.write_history();
        }
        noted
    }

    /// The exchange an answer pane follows is still in flight: the pane is to be drawn
    /// again before long, whether or not anything wakes the window.
    pub fn answer_in_flight(&self) -> bool {
        self.compose.current().and_then(|open| open.answer.as_ref()).is_some_and(|answer| match answer.state {
            AnswerState::Sending => true,
            AnswerState::Begun(seq) => answer.session == self.model.dir() && self.model.entry(seq).is_none_or(|entry| entry.in_flight && !self.model.stopped()),
            AnswerState::Refused(_) => false,
        })
    }

    /// What the answer pane says of `open`'s last sending in one line, and whether that
    /// is that it went wrong.
    pub fn answer_line(&self, open: &OpenDraft) -> Option<(String, bool)> {
        let answer = open.answer.as_ref()?;
        Some(match &answer.state {
            AnswerState::Sending => ("Sending…".to_string(), false),
            AnswerState::Refused(why) => (why.clone(), true),
            AnswerState::Begun(seq) => {
                let entry = self.model.entry(*seq).filter(|_| answer.session == self.model.dir());
                match entry {
                    Some(entry) if entry.in_flight && !self.model.stopped() => {
                        // The index says nothing between an exchange's two lines; its own
                        // record does.
                        let head = Session::open(&answer.session).and_then(|reader| reader.raw(*seq)).ok().filter(|raw| raw.status != 0);
                        match head {
                            Some(raw) => (format!("{} · the response is still open: {} so far", raw.status, crate::window::size_label(raw.res_bytes.max(body_so_far(&answer.session, *seq)))), false),
                            None => ("Waiting for the answer…".to_string(), false),
                        }
                    }
                    Some(entry) => (summary(entry, self.model.stopped()), entry.outcome.starts_with("failed") || entry.in_flight),
                    // An exchange of a session the window does not show now.
                    None => match Session::open(&answer.session).and_then(|reader| reader.raw(*seq)) {
                        Ok(raw) => {
                            let how = match (&raw.error, raw.status) {
                                (Some(error), _) => format!("failed: {error}"),
                                (None, 0) => raw.outcome.clone(),
                                (None, status) => status.to_string(),
                            };
                            (format!("{how} · exchange {seq} of an earlier session"), raw.error.is_some())
                        }
                        Err(_) => ("Waiting for the answer…".to_string(), false),
                    },
                }
            }
        })
    }
}

/// How many bytes of exchange `seq`'s response body are on disk.
fn body_so_far(session: &Path, seq: u64) -> u64 {
    Session::open(session).ok().and_then(|reader| std::fs::metadata(reader.response_body_path(seq)).ok()).map_or(0, |meta| meta.len())
}
