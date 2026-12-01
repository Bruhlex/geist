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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use serde_json::{Value, json};
use geist_core::session::Session;
use geist_core::trust::Runner;
use geist_core::{RunningProxy, control, sysproxy};

use base64::Engine as _;

use crate::compose::draft::{Draft, Identity};
use crate::compose::{Answer, AnswerState, DirectAnswer, OpenDraft, now};
use crate::detail::Waker;
use crate::feed::{Feed, Source};
use crate::window::{Origin, RunState, Screen, WinState, summary};

/// Gets the window a proxy when it has none. Called on a worker thread.
pub type Launcher = Arc<dyn Fn() -> io::Result<Launched> + Send + Sync>;

pub enum Launched {
    /// A proxy of the window's own, and the runtime it runs on.
    Own(RunningProxy, tokio::runtime::Runtime),
    /// A proxy that was running already, by its control socket.
    Attached(PathBuf),
}

/// Hands out what runs `networksetup` when the system proxy is switched. Called on a
/// worker thread, once for each switch.
///
/// The window is given one from outside, as it is given its [`Launcher`]: the real window
/// gets [`system_runner`], a test or a scene one that runs nothing.
pub type Runners = Arc<dyn Fn() -> io::Result<Box<dyn Runner + Send>> + Send + Sync>;

/// The real `networksetup`, for the real window and for nothing else: a test and a
/// headless run (a scene, a script) are refused, whoever asks and whatever was pressed.
pub fn system_runner() -> io::Result<Box<dyn Runner + Send>> {
    // The test build is asked first: it must not even read the process's arguments.
    if cfg!(test) || rune::is_headless() {
        return Err(io::Error::other("the system's network settings are never run against from a test or a headless run"));
    }
    Ok(Box::new(geist_core::trust::SystemRunner))
}

/// What is to be done once the window has a proxy.
pub enum Pending {
    /// Nothing more: the proxy was what was asked for (Menu, Start proxy).
    Show,
    /// Send the open draft of this number.
    Send(u64),
    /// Send these requests (`compose`'s `request`), in order: recorded exchanges of the
    /// session that was open, sent again. At most `concurrency` of them in flight at once,
    /// `delay_ms` between one start and the next, as the dialog said.
    Compose { requests: Vec<Value>, concurrency: u32, delay_ms: u64 },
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
    /// A draft was handed to Chrome through the extension: what came of it.
    SentThroughChrome { draft: u64, snapshot: Box<Draft>, session: PathBuf, result: Result<ChromeAnswer, String> },
    /// Chrome's cookies for the URL of an open draft were asked for.
    Cookies { draft: u64, result: Result<ChromeCookies, String> },
    /// The new exchanges in the order they began; with an error, those that had begun
    /// before it.
    Repeated { began: Vec<u64>, error: Option<String> },
    Launched { result: io::Result<Launched>, then: Pending },
    /// The system proxy was switched: what to say of it, or why it was not.
    SystemProxy { result: Result<String, String> },
    /// The proxy on `control` was told to record or not: whether it records now.
    Recording { control: PathBuf, result: Result<bool, String> },
    /// The proxy on `control` was asked what it is: its `status`.
    Status { control: PathBuf, result: Result<Value, String> },
    /// The proxy on `control` was asked for its rules (`set` false) or to change them
    /// (`set` true): the rule set in force afterwards, and why a change was not made.
    Rules { control: PathBuf, rules: Result<Value, String>, refused: Option<String>, set: bool },
    /// The proxy on `control` was asked what its breakpoints hold.
    Held { control: PathBuf, result: Result<Vec<crate::breakpoint_ui::HeldItem>, String> },
    /// The proxy on `control` was asked for the body of hold `id`.
    HeldBody { control: PathBuf, id: u64, result: Result<Option<Vec<u8>>, String> },
    /// The proxy on `control` was asked to let hold `id` go on, or to abort it.
    LetGo { control: PathBuf, id: u64, result: Result<(), String> },
    /// The proxy on `control` was asked how its WireGuard stands, or to change it.
    Wireguard { control: PathBuf, asked: crate::devices_ui::Asked, result: Result<Value, String> },
    /// The proxy on `control` was asked for the profile of device `name`. **The device's
    /// private key**: taken by the page of its code, or overwritten at once.
    Profile { control: PathBuf, name: String, result: Result<String, String> },
    /// The proxy on `control` was asked how its browser stands, to launch one, or to quit it.
    Browser { control: PathBuf, asked: crate::browser_ui::Asked, result: Result<Value, String> },
    /// A HAR file was written: how many exchanges, and where.
    HarExported { result: Result<(usize, PathBuf), String> },
    /// A HAR file was read into a new session: where, how many exchanges, what was skipped.
    HarOpened { file: PathBuf, result: Result<(PathBuf, usize, Vec<String>), String> },
}

/// What the proxy's bridge said of a request Chrome made.
pub struct ChromeAnswer {
    /// The exchange the proxy recorded for it, when Chrome is going through the proxy.
    pub seq: Option<u64>,
    /// The answer as the extension saw it.
    pub direct: DirectAnswer,
    /// What Chrome did not send as the draft had it.
    pub said: String,
}

/// What the extension said of the cookies Chrome holds for a URL.
pub struct ChromeCookies {
    /// The URL they were asked for: they are put only into a draft that is still for that
    /// site.
    pub url: String,
    /// The value of the `Cookie` header Chrome would send.
    pub header: String,
    pub count: usize,
    /// The cookies of the same host that this URL does not get, each with the reason.
    pub left_out: Vec<String>,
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

/// What a job hands back when it cannot hand back what it was for: made from why, and
/// sent when it is let go of without having been told the job is done — the job panicked,
/// or no thread could be started for it.
struct Lost<F: FnOnce(String) -> Done> {
    send: Sender<Done>,
    waker: Option<Waker>,
    lost: Option<F>,
}

impl<F: FnOnce(String) -> Done> Lost<F> {
    fn say(&mut self, done: Done) {
        let _ = self.send.send(done);
        if let Some(wake) = &self.waker {
            wake();
        }
    }

    fn lost(&mut self, why: String) {
        if let Some(lost) = self.lost.take() {
            let done = lost(why);
            self.say(done);
        }
    }
}

impl<F: FnOnce(String) -> Done> Drop for Lost<F> {
    fn drop(&mut self) {
        self.lost("no worker could be started for it".to_string());
    }
}

/// What a panic said, as text.
fn panic_text(panic: &(dyn std::any::Any + Send)) -> String {
    panic.downcast_ref::<&str>().map(|said| said.to_string()).or_else(|| panic.downcast_ref::<String>().cloned()).unwrap_or_else(|| "no reason given".to_string())
}

impl Jobs {
    /// Runs `job` on a thread of its own; what it returns is taken by the window when it
    /// next wakes. Every job hands something back: one that panics, or that no thread
    /// could be started for, hands back what `lost` makes of why — so that nothing the
    /// window set while it waits for the job (a "busy", a "reading") stays set.
    pub(crate) fn run(&self, job: impl FnOnce() -> Done + Send + 'static, lost: impl FnOnce(String) -> Done + Send + 'static) {
        let mut guard = Lost { send: self.send.clone(), waker: self.waker.clone(), lost: Some(lost) };
        let spawned = std::thread::Builder::new().name("geist-ask".into()).spawn(move || match std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)) {
            Ok(done) => {
                guard.lost = None;
                guard.say(done);
            }
            Err(panic) => guard.lost(format!("it failed: {}", panic_text(panic.as_ref()))),
        });
        // Without a thread the job is dropped here, and with it the guard: it says so.
        let _ = spawned;
    }
}

impl Jobs {
    /// Tells the proxy on `control` to record or not, on a worker.
    pub(crate) fn record(&self, control: PathBuf, on: bool) {
        let again = control.clone();
        self.run(
            move || {
                let result = ask(&control, &json!({"cmd": "record", "on": on}), Some(control::REQUEST_TIMEOUT)).map(|reply| reply["recording"].as_bool().unwrap_or(on));
                Done::Recording { control, result }
            },
            move |why| Done::Recording { control: again, result: Err(why) },
        );
    }

    /// Asks the proxy on `control` for its `status`, on a worker.
    pub(crate) fn status(&self, control: PathBuf) {
        let again = control.clone();
        self.run(move || Done::Status { result: ask(&control, &json!({"cmd": "status"}), Some(control::REQUEST_TIMEOUT)), control }, move |why| Done::Status { control: again, result: Err(why) });
    }
}

/// How long the proxy is given to begin a composed request: it reads the request, which
/// may be large, and whatever the identity asked for needs.
const COMPOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Asks the proxy on `control` and returns its reply, or its error in its own words. The
/// answer is waited for `within` (`None`: as long as it takes, which is right for `repeat`
/// alone: it answers when the last repetition has begun).
pub(crate) fn ask(control: &Path, command: &Value, within: Option<std::time::Duration>) -> Result<Value, String> {
    match control::request_json_within(control, command, within) {
        Ok(reply) if reply["ok"] == true => Ok(reply),
        Ok(reply) => Err(reply["error"].as_str().unwrap_or("the proxy refused and gave no reason").to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Sends `request` (`compose`'s) and returns the new exchange's number.
fn compose(control: &Path, request: Value, identity: Option<String>, from: Option<u64>) -> Result<u64, String> {
    let reply = ask(control, &json!({"cmd": "compose", "request": request, "identity": identity, "from": from}), Some(COMPOSE_TIMEOUT))?;
    reply["seq"].as_u64().ok_or_else(|| format!("the proxy's answer names no exchange: {reply}"))
}

/// How long the proxy is given to answer what it relays to the Chrome extension: the bridge
/// itself gives up on an extension that says nothing, and answers that; a proxy that has
/// not answered a while after that is stuck.
const BRIDGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(geist_core::bridge::REPLY_TIMEOUT.as_secs() + control::REQUEST_TIMEOUT.as_secs());

/// Hands `request` (`compose`'s) to Chrome through the proxy's bridge and waits for what
/// the extension says of the answer.
fn through_chrome(control: &Path, request: Value) -> Result<ChromeAnswer, String> {
    let reply = ask(control, &json!({"cmd": "bridge", "op": "fetch", "request": request}), Some(BRIDGE_TIMEOUT))?;
    let response = &reply["response"];
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let headers = response["headers"].as_array().into_iter().flatten().map(|pair| (text(&pair[0]), text(&pair[1]))).collect();
    let body = base64::engine::general_purpose::STANDARD.decode(response["body_b64"].as_str().unwrap_or_default()).map_err(|e| format!("the extension's answer holds a body that is not base64: {e}"))?;
    let direct = DirectAnswer {
        status: response["status"].as_u64().unwrap_or(0) as u16,
        status_text: text(&response["status_text"]),
        url: text(&response["url"]),
        headers,
        body,
        truncated: response["truncated"] == true,
    };
    let not_set: Vec<String> = reply["not_set"].as_array().into_iter().flatten().map(|lost| format!("{} ({})", text(&lost["name"]), text(&lost["why"]))).collect();
    let by_rule: Vec<String> = reply["by_rule"].as_array().into_iter().flatten().map(text).collect();
    let mut said = "Sent by Chrome, through the extension: the head is Chrome's own but for what the draft could set.".to_string();
    if !not_set.is_empty() {
        said.push_str(&format!(" Not sent as written: {}.", not_set.join("; ")));
    }
    if !by_rule.is_empty() {
        said.push_str(&format!(" Set by a rule of the extension, for this request alone: {}.", by_rule.join(", ")));
    }
    if response["redirect_not_followed"] == true {
        said.push_str(" The answer was a redirect, which Chrome was not let follow: the proxy's marker would have gone with it. The recorded exchange says where it points.");
    }
    Ok(ChromeAnswer { seq: reply["seq"].as_u64(), direct, said })
}

/// Asks the extension, through the proxy's bridge, which cookies Chrome would send to `url`.
fn chrome_cookies(control: &Path, url: &str) -> Result<ChromeCookies, String> {
    let reply = ask(control, &json!({"cmd": "bridge", "op": "cookies", "url": url}), Some(BRIDGE_TIMEOUT))?;
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    Ok(ChromeCookies {
        url: url.to_string(),
        header: text(&reply["header"]),
        count: reply["cookies"].as_array().map_or(0, Vec::len),
        left_out: reply["left_out"].as_array().into_iter().flatten().map(|left| format!("{} ({})", text(&left["name"]), text(&left["why"]))).collect(),
    })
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
        if draft.identity == Identity::Chrome {
            // Not the proxy's to send: its bridge hands the request to the extension, and
            // answers when Chrome has an answer (or has not, in time).
            self.set_answer(id, AnswerState::Sending, session.clone(), None);
            let (snapshot, again) = (Box::new(draft.clone()), session.clone());
            return self.jobs.run(
                move || {
                    let result = draft.to_request().and_then(|request| through_chrome(&control, request.to_json()));
                    Done::SentThroughChrome { draft: id, snapshot: Box::new(draft), session, result }
                },
                move |why| Done::SentThroughChrome { draft: id, snapshot, session: again, result: Err(why) },
            );
        }
        let (identity, from, said) = draft.wire_identity(&session);
        self.set_answer(id, AnswerState::Sending, session.clone(), said.clone());
        let (snapshot, again, said_again) = (Box::new(draft.clone()), session.clone(), said.clone());
        self.jobs.run(
            move || {
                // A body that is a file is read here, not on the window's thread.
                let result = draft.to_request().and_then(|request| compose(&control, request.to_json(), identity, from));
                Done::Sent { draft: id, snapshot: Box::new(draft), session, said, result }
            },
            move |why| Done::Sent { draft: id, snapshot, session: again, said: said_again, result: Err(why) },
        );
    }

    /// Headers, Use Chrome's cookies: asks the extension which cookies Chrome would send
    /// to the draft's URL and puts them into its `Cookie` line. They go into the draft and
    /// nowhere else; a saved request keeps them only when the person then saves it.
    pub fn use_chrome_cookies(&mut self) {
        let Some(open) = self.compose.current_mut() else { return };
        if open.draft.assume_scheme() {
            open.refresh();
        }
        let (id, url) = (open.draft.id, open.draft.url.trim().to_string());
        self.compose.notice.clear();
        if url.is_empty() {
            self.compose.notice = "Chrome's cookies are asked for by URL, and this request has none yet.".into();
            return;
        }
        let Some((control, _)) = self.proxy() else {
            self.compose.notice = "Chrome's cookies could not be had: no proxy is running here, and Chrome is asked through the proxy.".into();
            return;
        };
        self.jobs.run(move || Done::Cookies { draft: id, result: chrome_cookies(&control, &url) }, move |why| Done::Cookies { draft: id, result: Err(why) });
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
                    let reply = ask(&control, &json!({"cmd": "repeat", "seq": seq, "count": count, "concurrency": concurrency, "delay_ms": delay_ms}), None);
                    match reply {
                        Ok(reply) => began.extend(reply["seqs"].as_array().into_iter().flatten().filter_map(Value::as_u64)),
                        Err(error) => return Done::Repeated { began, error: Some(error) },
                    }
                }
                Done::Repeated { began, error: None }
            }, |why| Done::Repeated { began: Vec::new(), error: Some(why) });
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
                let body = recorded_body(&reader.request_body_path(*seq))?;
                let request = Draft::from_entry(&raw, &body).to_request().map_err(io::Error::other)?.to_json();
                requests.extend(std::iter::repeat_n(request, count.clamp(1, 1000) as usize));
            }
            Ok(requests)
        });
        match requests {
            Ok(requests) => self.launch(Pending::Compose { requests, concurrency, delay_ms }),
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
            let body = recorded_body(&reader.request_body_path(seq))?;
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

    /// Whether "Start proxy" has anything to do: no proxy is followed, and the window was
    /// given the means to get one.
    pub fn can_start_proxy(&self) -> bool {
        self.launcher.is_some() && self.proxy().is_none()
    }

    /// Whether the proxy that is followed is the window's own and running.
    pub fn can_stop_proxy(&self) -> bool {
        self.status.origin == Origin::Own && self.proxy().is_some()
    }

    /// Menu, Start proxy: the proxy that is running on the usual port, else one of the
    /// window's own, shown in place of what is shown now.
    pub fn start_proxy(&mut self) {
        self.menu = false;
        if self.proxy().is_some() {
            self.status.error = "a proxy is running here already".into();
        } else if self.launcher.is_none() {
            self.status.error = "this window cannot start a proxy: `geist run` does it".into();
        } else {
            self.status.error.clear();
            self.status.notice = "Starting a proxy…".into();
            self.launch(Pending::Show);
        }
    }

    /// Menu, Stop proxy: ends the window's own proxy, in order (what is in flight is
    /// written as incomplete). What it recorded stays shown, to be read.
    pub fn stop_proxy(&mut self) {
        self.menu = false;
        if self.status.origin != Origin::Own || self.proxy().is_none() {
            self.status.error = match self.status.origin {
                Origin::Attached if self.proxy().is_some() => "the proxy that is shown is not this window's to stop: `geist stop` does it".into(),
                _ => "no proxy of this window's is running".into(),
            };
            return;
        }
        if self.status.system_proxy {
            // Stopped now, it would leave the system pointing at a port nobody listens on.
            self.status.error = "the system proxy points at this proxy: switch it off first (Menu, System proxy), then stop".into();
            return;
        }
        // Letting go of the feed stops the proxy and waits until it has; its runtime after.
        self.feed = Feed::start(Source::Closed, || {});
        self.drop_runtime();
        // What was in flight got its end on record while the proxy stopped, when nobody
        // was listening any more: the list is read from the disk once more.
        let _ = self.model.heal();
        self.model.set_stopped();
        self.status.error.clear();
        self.status.notice = format!("The proxy on {} was stopped. Its session stays here to be read.", self.status.address);
    }

    /// Whether the system proxy can be switched now: the window was given the means, no
    /// switch is under way, and there is a proxy to point at or something to put back.
    pub fn can_switch_system_proxy(&self) -> bool {
        self.runners.is_some() && self.config_dir.is_some() && !self.system_busy && (self.status.system_proxy || self.proxy().is_some())
    }

    /// The addresses the system is told for the proxy that is followed: where it listens,
    /// or this machine's own address when it listens on every interface.
    fn system_target(&self) -> Result<(SocketAddr, Option<SocketAddr>), String> {
        if self.proxy().is_none() {
            return Err("no proxy is running here to point the system at".into());
        }
        let reachable = |addr: SocketAddr| match addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()),
            IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port()),
            _ => addr,
        };
        let http: SocketAddr = self.status.address.parse().map_err(|_| format!("the proxy's address {:?} is not one the system can be pointed at", self.status.address))?;
        let socks = self.status.socks.as_deref().and_then(|socks| socks.parse::<SocketAddr>().ok());
        Ok((reachable(http), socks.map(reachable)))
    }

    /// Menu, System proxy: points the system's network services at the proxy, or puts
    /// back what they had, as `geist system-proxy on|off` does and with the same
    /// saved state. The commands run on a worker, through the runner the window was given;
    /// what came of it is said in the status line.
    pub fn switch_system_proxy(&mut self) {
        self.menu = false;
        if self.system_busy {
            return;
        }
        let (Some(runners), Some(dir)) = (self.runners.clone(), self.config_dir.clone()) else {
            self.status.error = "this window cannot switch the system proxy: `geist system-proxy on|off` does it".into();
            return;
        };
        let target = if self.status.system_proxy {
            None
        } else {
            match self.system_target() {
                Ok(target) => Some(target),
                Err(why) => {
                    self.status.error = why;
                    return;
                }
            }
        };
        self.system_busy = true;
        self.status.error.clear();
        self.status.notice.clear();
        self.jobs.run(move || {
            let switched = || -> io::Result<String> {
                let mut runner = runners()?;
                let Some((http, socks)) = target else {
                    return Ok(if sysproxy::off(&dir, &mut *runner)? {
                        "System proxy off: the network services have what they had before.".to_string()
                    } else {
                        "System proxy off: there was nothing to put back.".to_string()
                    });
                };
                sysproxy::on(&dir, http, socks, &mut *runner)?;
                let saved = sysproxy::status(&dir);
                let services: Vec<&str> = saved.iter().flat_map(|saved| &saved.services).map(|service| service.name.as_str()).collect();
                let mut said = format!("System proxy on: {} now go through {http}.", if services.is_empty() { "the network services".to_string() } else { services.join(", ") });
                for service in saved.iter().flat_map(sysproxy::Saved::authenticated) {
                    said.push_str(&format!(" {service} had a user name and password: switching off puts the address back, the password has to be entered again."));
                }
                Ok(said)
            };
            Done::SystemProxy { result: switched().map_err(|e| e.to_string()) }
        }, |why| Done::SystemProxy { result: Err(why) });
    }

    fn launch(&mut self, then: Pending) {
        let Some(launcher) = self.launcher.clone() else { return };
        // When the launch is lost, what was to follow is not done: the draft that waited
        // for it is told why; repeats are said in the status line.
        let lost = match &then {
            Pending::Send(id) => Pending::Send(*id),
            _ => Pending::Show,
        };
        self.jobs.run(move || Done::Launched { result: launcher(), then }, move |why| Done::Launched { result: Err(io::Error::other(why)), then: lost });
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
        let had = !self.model.dir().as_os_str().is_empty();
        self.replace_session(opened);
        self.refresh_status();
        // Its rules, and what it holds: asked on workers.
        self.read_rules();
        self.read_held();
        let kept = if had { "; the one that was open is still on disk (Menu, Open session…)" } else { "" };
        self.compose.notice = format!("{how} {} to send this. The window now shows that proxy's session{kept}.", self.status.address);
        self.status.notice = format!("{how} {}. The window now shows its session{kept}.", self.status.address);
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
                Done::SentThroughChrome { draft, snapshot, session, result } => match result {
                    Ok(ChromeAnswer { seq: Some(seq), said, .. }) => {
                        self.compose.history.push(&snapshot, seq, &session, now());
                        self.compose.write_history();
                        self.set_answer(draft, AnswerState::Begun(seq), session, Some(said));
                    }
                    // Chrome was not going through the proxy: nothing was recorded, and what
                    // the extension saw of the answer is all there is.
                    Ok(ChromeAnswer { seq: None, direct, said }) => self.set_answer(draft, AnswerState::Direct(Box::new(direct)), session, Some(said)),
                    Err(why) => self.set_answer(draft, AnswerState::Refused(why), session, None),
                },
                Done::Cookies { draft, result } => {
                    // The site the cookies are for: scheme, host and port.
                    let site = |url: &str| geist_core::rules::Url::parse(url.trim()).map(|url| (url.scheme, url.host, url.port));
                    let now = self.compose.by_id(draft).map(|open| open.draft.url.clone());
                    self.compose.notice = match result {
                        // The draft went to another site while Chrome was asked: they are not its.
                        Ok(got) if now.as_deref().is_some_and(|now| site(now) != site(&got.url)) => format!(
                            "Chrome's cookies for {} were not put in: the request is for another site now ({}). Ask for Chrome's cookies again.",
                            got.url,
                            now.unwrap_or_default().trim()
                        ),
                        Ok(got) => {
                            if let Some(open) = self.compose.by_id(draft) {
                                open.draft.set_cookie_header(&got.header);
                                open.refresh();
                            }
                            self.compose.touch();
                            let mut said = match got.count {
                                0 => "Chrome holds no cookie it would send to this URL: the request has no Cookie line.".to_string(),
                                1 => "Cookie holds the 1 cookie Chrome would send to this URL.".to_string(),
                                n => format!("Cookie holds the {n} cookies Chrome would send to this URL."),
                            };
                            if !got.left_out.is_empty() {
                                said.push_str(&format!(" Left out: {}.", got.left_out.join(", ")));
                            }
                            said
                        }
                        Err(why) => format!("Chrome's cookies could not be had: {why}"),
                    };
                }
                Done::Repeated { began, error } => {
                    if let Some(error) = error {
                        self.status.error = match began.len() {
                            0 => error,
                            n => format!("{error} ({n} had been sent before that)"),
                        };
                    }
                    self.select_when_there = began;
                }
                Done::SystemProxy { result } => {
                    self.system_busy = false;
                    // What was saved says how it stands; the proxy is asked without waiting.
                    self.refresh_status_soon();
                    match result {
                        Ok(said) => self.status.notice = said,
                        Err(why) => self.status.error = why,
                    }
                }
                Done::Recording { control, result } => self.recording_switched(&control, result),
                Done::Status { control, result } => {
                    if self.feed.control() == Some(control.as_path()) {
                        match result {
                            Ok(said) => self.apply_status(Some(&said)),
                            Err(why) => {
                                // A proxy that does not say how it stands has no bridge to ask through.
                                self.status.bridge = None;
                                self.status.error = why;
                            }
                        }
                    }
                }
                Done::Rules { control, rules, refused, set } => self.rules_arrived(&control, rules, refused, set),
                Done::Held { control, result } => self.held_arrived(&control, result),
                Done::HeldBody { control, id, result } => self.held_body_arrived(&control, id, result),
                Done::LetGo { control, id, result } => self.let_go_answered(&control, id, result),
                Done::Wireguard { control, asked, result } => self.wireguard_answered(&control, asked, result),
                Done::Profile { control, name, result } => self.profile_arrived(&control, &name, result),
                Done::Browser { control, asked, result } => self.browser_answered(&control, asked, result),
                Done::HarExported { result } => self.har_exported(result),
                Done::HarOpened { file, result } => self.har_opened(&file, result),
                Done::Launched { result, then } => {
                    let adopted = result.and_then(|launched| self.adopt(launched));
                    match (adopted, then) {
                        (Ok(()), Pending::Show) => self.compose.notice.clear(),
                        (Err(e), Pending::Show) => {
                            self.status.notice.clear();
                            self.status.error = format!("the proxy could not be started: {e}");
                        }
                        (Ok(()), Pending::Send(id)) => self.send_now(id),
                        (Ok(()), Pending::Compose { requests, concurrency, delay_ms }) => {
                            let Some((control, session)) = self.proxy() else { continue };
                            // Said where the repeat was asked for: these are not the
                            // recorded client's requests any more.
                            self.status.notice.push_str(&format!(
                                " {} sent from there as composed request{}: as the proxy sends a request of its own, not with the identity of the client that was recorded.",
                                if requests.len() == 1 { "The request is".to_string() } else { format!("The {} requests are", requests.len()) },
                                if requests.len() == 1 { "" } else { "s" },
                            ));
                            self.jobs.run(move || compose_paced(&control, &session, requests, concurrency, delay_ms), |why| Done::Repeated { began: Vec::new(), error: Some(why) });
                        }
                        (Err(e), Pending::Send(id)) => self.set_answer(id, AnswerState::Refused(format!("No proxy is running here, and none could be started to send this: {e}")), PathBuf::new(), None),
                        (Err(e), Pending::Compose { .. }) => self.status.error = format!("no proxy is running here, and none could be started: {e}"),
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
            AnswerState::Refused(_) | AnswerState::Direct(_) => false,
        })
    }

    /// What the answer pane says of `open`'s last sending in one line, and whether that
    /// is that it went wrong.
    pub fn answer_line(&self, open: &OpenDraft) -> Option<(String, bool)> {
        let answer = open.answer.as_ref()?;
        Some(match &answer.state {
            AnswerState::Sending => ("Sending…".to_string(), false),
            AnswerState::Refused(why) => (why.clone(), true),
            AnswerState::Direct(direct) => (
                format!(
                    "{}{} · {}{} · not recorded: Chrome is not going through the proxy",
                    direct.status,
                    if direct.status_text.is_empty() { String::new() } else { format!(" {}", direct.status_text) },
                    crate::window::size_label(direct.body.len() as u64),
                    if direct.truncated { " (the body is longer; this is all the extension reports back)" } else { "" },
                ),
                false,
            ),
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

/// Sends `requests` as composed ones, in order, as a repeat is paced: at most `concurrency`
/// of them in flight at once, `delay_ms` between one start and the next. (`compose` answers
/// when its exchange has begun; whether it has ended is in the exchange's record in
/// `session`.)
fn compose_paced(control: &Path, session: &Path, requests: Vec<Value>, concurrency: u32, delay_ms: u64) -> Done {
    use std::time::{Duration, Instant};
    let reader = Session::open(session).ok();
    let in_flight = |seq: &u64| reader.as_ref().is_some_and(|reader| reader.raw(*seq).is_ok_and(|raw| raw.end.is_none()));
    let (most, delay) = (concurrency.max(1) as usize, Duration::from_millis(delay_ms));
    let (mut began, mut open, mut last): (Vec<u64>, Vec<u64>, Option<Instant>) = (Vec::new(), Vec::new(), None);
    for request in requests {
        loop {
            open.retain(&in_flight);
            if open.len() < most {
                break;
            }
            // A proxy that has stopped ends nothing any more.
            if !control.exists() {
                return Done::Repeated { began, error: Some("the proxy stopped before all of them were sent".into()) };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if let Some(last) = last {
            std::thread::sleep(delay.saturating_sub(last.elapsed()));
        }
        last = Some(Instant::now());
        match compose(control, request, None, None) {
            Ok(seq) => {
                began.push(seq);
                open.push(seq);
            }
            Err(error) => return Done::Repeated { began, error: Some(error) },
        }
    }
    Done::Repeated { began, error: None }
}

/// A recorded body: the bytes of its file, or nothing when there is no file (an empty
/// body has none). What has that name and is not a file (a FIFO in a directory somebody
/// else made, which would be waited on for good) is an error that says so.
pub fn recorded_body(path: &Path) -> io::Result<Vec<u8>> {
    match geist_core::files::read_regular(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        read => read,
    }
}

/// How many bytes of exchange `seq`'s response body are on disk.
fn body_so_far(session: &Path, seq: u64) -> u64 {
    Session::open(session).ok().and_then(|reader| std::fs::metadata(reader.response_body_path(seq)).ok()).map_or(0, |meta| meta.len())
}
