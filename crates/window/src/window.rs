//! The window: its state and its frame — the toolbar, the list on the left, the selected
//! exchange on the right, the status line.
//!
//! Everything it shows comes from the model, and the model from the session's index: a
//! live run is followed through the feed, a recorded one is read from its directory. What
//! the window changes it changes as the command line would: recording through the proxy's
//! control socket, marks and selection through `marks.json`.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rune::{Align, Color, Cursor, Cx, El, FileDialogOptions, FileDialogResult, Key, KeyEvent, Mods, Side, Span, TextEdit, Tx, col, el, icon, row, text, text_input};
use serde_json::json;
use geist_core::{RunningProxy, control, marks, session, sysproxy};

use crate::actions::{Jobs, Launcher, Runners};
use crate::find::{Hit, Place, Search};
use crate::menu::{Certificate, Extension};
use crate::har_ui::HarExport;
use crate::viewers::Viewer;
use crate::compose::Compose;
use crate::detail::{self, Pane};
use crate::feed::{self, Feed, Source};
use crate::layout::Layout;
use crate::layout_ui::{self, Grip, Handle, Sizes};
use crate::list::{self, ROW_H};
use crate::model::{Entry, Filter, Model, Row, View};
use crate::parts::{self, GRIP};
use crate::theme::{self, BAR_H, PAD, R_M, R_S, S2, S3, S4, SetIn, Ui, tool_button};

/// The tabs of the detail pane.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Tab {
    #[default]
    Overview,
    Request,
    Response,
    Cookies,
    Tls,
    Http2,
    WebSocket,
    Timing,
}

impl Tab {
    pub const ALL: [Tab; 8] = [Tab::Overview, Tab::Request, Tab::Response, Tab::Cookies, Tab::Tls, Tab::Http2, Tab::WebSocket, Tab::Timing];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Request => "Request",
            Tab::Response => "Response",
            Tab::Cookies => "Cookies",
            Tab::Tls => "TLS",
            Tab::Http2 => "HTTP/2",
            Tab::WebSocket => "WebSocket",
            Tab::Timing => "Timing",
        }
    }

    /// [`Tab::title`] on an exchange of protocol `proto` (as recorded): the tab of the frames
    /// is "HTTP/3" for an HTTP/3 exchange, whose connection is QUIC and whose tab lists its
    /// packets.
    pub fn title_for(self, proto: &str) -> &'static str {
        match self {
            Tab::Http2 if proto == "HTTP/3" => "HTTP/3",
            tab => tab.title(),
        }
    }
}

/// The two halves of the window.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Screen {
    /// What passed through the proxy.
    #[default]
    Traffic,
    /// Requests the proxy is asked to make.
    Compose,
}

/// "Repeat…": how often, how many at once, how long between two.
pub struct RepeatDialog {
    pub seqs: Vec<u64>,
    pub count: TextEdit,
    pub concurrency: TextEdit,
    pub delay: TextEdit,
    pub error: String,
}

/// What a key or the menu of a row says about the exchanges that are selected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MarkChange {
    /// Bookmarks them all; takes the bookmark off when all of them have one.
    Bookmark,
    /// Strikes them all through; takes that back when all of them are.
    Strike,
    /// One of [`marks::COLOURS`] for all of them, or none.
    Highlight(Option<&'static str>),
}

/// The key of Find's field, for whoever gives it the focus.
pub const FIND_KEY: &str = "find-input";

/// Find, open under the list: what is looked for and what was found.
pub struct Find {
    pub query: TextEdit,
    pub case_sensitive: bool,
    /// The search the hits are of, while it runs.
    search: Option<Search>,
    pub hits: Vec<Hit>,
    /// The hit that was opened last.
    pub at: Option<usize>,
    /// There was more to find than is listed.
    pub capped: bool,
}

impl Find {
    fn new() -> Find {
        Find { query: TextEdit::new(""), case_sensitive: false, search: None, hits: Vec::new(), at: None, capped: false }
    }

    /// Nothing is being looked for: every hit there is, is listed.
    pub fn done(&self) -> bool {
        self.search.as_ref().is_none_or(Search::done)
    }
}

/// Where what the window shows comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Origin {
    /// Nothing is open.
    #[default]
    None,
    /// A session directory, read and not recorded into by anyone the window knows of.
    Session,
    /// A proxy somebody else started, followed through its control socket.
    Attached,
    /// The window's own proxy.
    Own,
}

/// What the window knows beside the session itself.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Status {
    pub origin: Origin,
    /// Where the proxy listens for HTTP, `127.0.0.1:9999`. Empty without a proxy.
    pub address: String,
    /// Where it listens for SOCKS5, when it does.
    pub socks: Option<String>,
    /// The Data API of the run, `http://127.0.0.1:7777`, when it has one.
    pub api: Option<String>,
    /// The proxy's bridge to the Chrome extension, when it has one.
    pub bridge: Option<BridgeStatus>,
    /// The proxy's WireGuard endpoint, when it is on.
    pub wireguard: Option<WgStatus>,
    /// The limits on the proxy's old sessions, when it has any.
    pub auto_save: Option<AutoSaveStatus>,
    /// Where the proxy copies its session to, when it does, and whether that works.
    pub mirror: Option<MirrorStatus>,
    /// Where the proxy reads HTTP/3 (`--h3`), when it does.
    pub h3: Option<String>,
    /// Its reverse proxies: where each listens, where it sends, whether the client's Host
    /// goes along.
    pub reverse: Vec<(String, String, bool)>,
    /// Its port forwards: where each listens, where it passes connections to.
    pub forward: Vec<(String, String)>,
    /// Whether the system's proxy settings point at the proxy: what the proxy's `status`
    /// says, or the state saved in the window's own config directory.
    pub system_proxy: bool,
    /// The last thing that went wrong, for the status line. Empty when nothing did.
    pub error: String,
    /// The last thing that was done and is worth saying, for the status line.
    pub notice: String,
}

/// What the proxy's `status` says of its bridge to the Chrome extension.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgeStatus {
    /// `127.0.0.1:7778`.
    pub addr: String,
    /// An extension is connected and has proved the token.
    pub connected: bool,
    /// `Chrome 149`, as the extension says.
    pub browser: Option<String>,
}

/// What the proxy's `status` says of its WireGuard endpoint when it is on: never a key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WgStatus {
    /// `0.0.0.0:51820`.
    pub addr: String,
    /// How many devices may join.
    pub devices: usize,
}

impl WgStatus {
    /// From `status`'s `wireguard`; `None` when it is off (or the proxy does not say).
    pub fn of(said: &serde_json::Value) -> Option<WgStatus> {
        said.is_object().then(|| WgStatus { addr: said["addr"].as_str().unwrap_or_default().to_string(), devices: said["peers"].as_array().map_or(0, Vec::len) })
    }

    /// The toolbar's chip: `WireGuard · 2 devices`.
    pub fn chip(&self) -> String {
        format!("WireGuard · {} device{}", self.devices, if self.devices == 1 { "" } else { "s" })
    }

    /// The status line's: `WireGuard :51820`.
    pub fn line(&self) -> String {
        match self.addr.parse::<SocketAddr>() {
            Ok(addr) => format!("WireGuard :{}", addr.port()),
            Err(_) => format!("WireGuard {}", self.addr),
        }
    }
}

/// What the proxy's `status` says of its auto-save limits (`run --auto-save-keep`,
/// `--auto-save-max-gb`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoSaveStatus {
    /// The sessions directory the limits apply to.
    pub dir: String,
    pub keep: Option<u64>,
    pub max_bytes: Option<u64>,
    /// How many old sessions were removed since the proxy started, and their bytes.
    pub removed: u64,
    pub removed_bytes: u64,
    /// Why the limits could not be applied the last time, when they could not.
    pub error: Option<String>,
}

impl AutoSaveStatus {
    /// From `status`'s `auto_save`; `None` without limits.
    pub fn of(said: &serde_json::Value) -> Option<AutoSaveStatus> {
        said.is_object().then(|| AutoSaveStatus {
            dir: said["dir"].as_str().unwrap_or_default().to_string(),
            keep: said["keep"].as_u64(),
            max_bytes: said["max_bytes"].as_u64(),
            removed: said["removed"].as_u64().unwrap_or(0),
            removed_bytes: said["removed_bytes"].as_u64().unwrap_or(0),
            error: said["error"].as_str().map(str::to_string),
        })
    }

    /// The limits as the core says them: `keep 10 sessions, at most 20 GB`.
    fn limits(&self) -> String {
        let limits = geist_core::autosave::AutoSave { keep: self.keep.map(|keep| keep as usize), max_bytes: self.max_bytes, ..Default::default() };
        limits.said()
    }

    /// The status line's: `Auto-save: keep 10 · 20 GB`.
    pub fn line(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(keep) = self.keep {
            parts.push(format!("keep {keep}"));
        }
        if let Some(max) = self.max_bytes {
            parts.push(geist_core::autosave::size_said(max));
        }
        if self.failing() {
            parts.push("failing".to_string());
        }
        format!("Auto-save: {}", parts.join(" · "))
    }

    /// What pointing at the line says.
    pub fn help(&self) -> String {
        let mut help = format!("Old sessions in {} beyond {} are removed, the oldest first", self.dir, self.limits());
        if self.removed > 0 {
            help.push_str(&format!(": {} so far ({})", self.removed, geist_core::autosave::size_said(self.removed_bytes)));
        }
        if let Some(error) = &self.error {
            help.push_str(&format!(". The last time they could not be applied: {error}"));
        }
        help
    }

    pub fn failing(&self) -> bool {
        self.error.is_some()
    }
}

/// What the proxy's `status` says of the mirror of its session (`run --mirror`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MirrorStatus {
    /// Where the copy goes.
    pub to: String,
    pub ok: bool,
    pub error: Option<String>,
}

impl MirrorStatus {
    /// From `status`'s `mirror`; `None` without one.
    pub fn of(said: &serde_json::Value) -> Option<MirrorStatus> {
        said.is_object().then(|| MirrorStatus {
            to: said["to"].as_str().unwrap_or_default().to_string(),
            ok: said["ok"] != false,
            error: said["error"].as_str().map(str::to_string),
        })
    }

    /// Where the copy goes, as short as it is told apart: its folder and its own name.
    fn short(&self) -> String {
        let parts: Vec<&str> = self.to.trim_end_matches('/').rsplit('/').take(2).collect();
        parts.into_iter().rev().collect::<Vec<_>>().join("/")
    }

    /// The status line's: `Mirror: share/2026-12-01T10-00-00-42`, or that it fails.
    pub fn line(&self) -> String {
        if self.ok { format!("Mirror: {}", self.short()) } else { format!("Mirror failing: {}", self.short()) }
    }

    /// What pointing at the line says.
    pub fn help(&self) -> String {
        match (&self.error, self.ok) {
            (Some(error), false) => format!("Copying the session to {} fails: {error}. Recording goes on; the mirror is tried again", self.to),
            _ => format!("Every file of the session is copied to {} as well", self.to),
        }
    }
}

/// What the recording light says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RunState {
    Recording,
    /// The proxy forwards and records nothing that begins now.
    Paused,
    /// The proxy has stopped or gone away; the session is still there to read.
    Stopped,
    /// A session that is only read.
    ReadOnly,
    /// Nothing is open.
    Idle,
}

impl RunState {
    pub fn label(self) -> &'static str {
        match self {
            RunState::Recording => "Recording",
            RunState::Paused => "Paused",
            RunState::Stopped => "Stopped",
            RunState::ReadOnly => "Session",
            RunState::Idle => "No session",
        }
    }
}

/// What the cached rows of the list were built from.
type RowsKey = (u64, View, String);

pub struct WinState {
    pub model: Model,
    /// Before `runtime`: the window's own proxy is stopped, on the runtime, before that goes.
    pub feed: Feed,
    pub view: View,
    pub filter: TextEdit,
    /// The exchange the detail pane shows.
    pub selected: Option<u64>,
    /// What is selected beside it (with the command or the shift key held).
    pub also: BTreeSet<u64>,
    pub tab: Tab,
    pub screen: Screen,
    pub compose: Compose,
    /// The workers that ask the proxy to send, and what they have handed back.
    pub jobs: Jobs,
    /// Gets the window a proxy when something is to be sent and it has none.
    pub launcher: Option<Launcher>,
    /// Exchanges a repeat made, to be selected once the list has them.
    pub select_when_there: Vec<u64>,
    /// The selection changed from somewhere else than the list: scroll it into sight.
    pub reveal: bool,
    /// The menu of the list's rows is open, where the pointer was.
    pub context: Option<rune::PointerPress>,
    pub repeat_dialog: Option<RepeatDialog>,
    /// The field that is to get the focus when the window next has a say.
    pub focus: Option<&'static str>,
    /// When the answer pane last looked at an exchange in flight.
    answer_seen: f64,
    /// What the detail pane has chosen and has made of the selected exchange.
    pub detail: Pane,
    pub status: Status,
    /// The toolbar's menu is open.
    pub menu: bool,
    /// Find is open under the list.
    pub find: Option<Find>,
    /// "Certificate…" is open.
    pub certificate: Option<Certificate>,
    /// "Chrome extension…" is open.
    pub extension: Option<Extension>,
    /// "Devices…": WireGuard and the devices that join through it, and the panel of them.
    pub devices: crate::devices_ui::DevicesUi,
    /// "Open a browser through the proxy…", and whether the window launched one.
    pub browser: crate::browser_ui::BrowserUi,
    /// The proxy's rules as it last reported them, and the panel that shows a list of them.
    pub rules: crate::rules_ui::RulesUi,
    /// What the proxy's breakpoints hold, and the panes in which that is changed.
    pub held: crate::breakpoint_ui::HeldUi,
    /// When the proxy was last asked how its bridge stands.
    bridge_read: f64,
    /// Where the proxy keeps its certificate authority and what it saved of the system's
    /// proxy settings. `None`: nothing there is read or written (a scene, a test that
    /// names no directory).
    pub config_dir: Option<PathBuf>,
    /// What runs `networksetup` when the system proxy is switched. `None`: the window
    /// cannot switch it.
    pub runners: Option<Runners>,
    /// A switch of the system proxy is under way.
    pub system_busy: bool,
    /// The list's scroll offset and the height of what it shows, as the list last reported
    /// them: what a key needs to know to keep the selection in sight.
    pub scroll: Rc<Cell<[f32; 2]>>,
    // What the list was last built from and what came out, so that a render with nothing
    // new — and there are many — does not build it again.
    rows_cache: RefCell<Option<(RowsKey, Rc<Vec<Row>>)>>,
    /// When `marks.json` was last looked at.
    marks_read: f64,
    /// The runtime the window's own proxy runs on.
    _runtime: Option<tokio::runtime::Runtime>,
    /// The temporary directory of a scene's canned session, kept for as long as it is shown.
    pub scene: Option<tempfile::TempDir>,
    /// Where the dividers stand, which columns the list shows, where the detail pane is.
    pub layout: Layout,
    /// Where the layout is remembered (`layout.json`). `None`: it is not written anywhere
    /// (a scene, a test that names no directory).
    pub layout_dir: Option<PathBuf>,
    /// What was last measured of the window, for the dividers.
    pub sizes: Sizes,
    /// The divider that is being dragged.
    pub grip: Option<Grip>,
    /// The menu of the list's columns is open: where the pointer was, or under its button.
    pub columns_menu: Option<Option<rune::PointerPress>>,
    /// The content types of the exchanges the list has shown with that column on, read
    /// from their records once each.
    pub(crate) content_types: RefCell<std::collections::HashMap<u64, String>>,
    /// The sheet of "Export HAR…", when it is open.
    pub har_export: Option<HarExport>,
    /// "Listeners…" is open.
    pub listeners: bool,
    /// A HAR is being written or read, on a worker.
    pub har_busy: bool,
    /// Where "Open HAR…" puts the sessions it reads. `None`: beside the recorded ones
    /// (`geist` writes them to the same place).
    pub imports_dir: Option<PathBuf>,
}

impl Default for WinState {
    fn default() -> Self {
        WinState {
            model: Model::empty(),
            feed: Feed::start(Source::Closed, || {}),
            // In the order things happened: what a run reads like. The tree is a click away.
            view: View::Sequence,
            filter: TextEdit::new(""),
            selected: None,
            also: BTreeSet::new(),
            tab: Tab::default(),
            screen: Screen::default(),
            compose: Compose::default(),
            jobs: Jobs::default(),
            launcher: None,
            select_when_there: Vec::new(),
            reveal: false,
            context: None,
            repeat_dialog: None,
            focus: None,
            answer_seen: 0.0,
            detail: Pane::default(),
            status: Status::default(),
            menu: false,
            find: None,
            certificate: None,
            extension: None,
            devices: Default::default(),
            browser: Default::default(),
            rules: Default::default(),
            held: Default::default(),
            bridge_read: 0.0,
            config_dir: None,
            runners: None,
            system_busy: false,
            scroll: Rc::new(Cell::new([0.0, 0.0])),
            rows_cache: RefCell::new(None),
            marks_read: 0.0,
            _runtime: None,
            scene: None,
            layout: Layout::default(),
            layout_dir: None,
            sizes: Sizes::default(),
            grip: None,
            columns_menu: None,
            content_types: RefCell::new(std::collections::HashMap::new()),
            har_export: None,
            listeners: false,
            har_busy: false,
            imports_dir: None,
        }
    }
}

impl WinState {
    /// A session directory, to read.
    pub fn of_session(dir: &Path) -> io::Result<WinState> {
        // Said by the core in its own words when `dir` is no session.
        session::Session::open(dir)?;
        let mut model = Model::open(dir)?;
        // Nobody records into it: whatever its index says began to be held is not held.
        model.set_holds_nothing(true);
        Ok(WinState { model, status: Status { origin: Origin::Session, ..Status::default() }, ..WinState::default() })
    }

    /// The proxy that answers on `control`: its session, followed as it is recorded.
    pub fn attached(control: &Path, waker: impl Fn() + Send + 'static) -> io::Result<WinState> {
        let status = control::request(control, "status")?;
        let text = |key: &str| status.get(key).and_then(|value| value.as_str()).map(str::to_string);
        let dir = text("session").ok_or_else(|| io::Error::other(format!("the proxy on {} did not say where it records: {status}", control.display())))?;
        // Attached before the directory is read: what is written between the two is in
        // both, and a line said twice changes nothing.
        let feed = Feed::start(Source::Attached { control: control.to_path_buf() }, waker);
        Ok(WinState {
            model: Model::open(Path::new(&dir))?,
            feed,
            status: Status {
                origin: Origin::Attached,
                address: text("http").unwrap_or_default(),
                socks: text("socks"),
                api: text("api"),
                system_proxy: status["system_proxy"] == true,
                ..Status::default()
            },
            ..WinState::default()
        })
    }

    /// The window's own proxy, which runs on `runtime` and stops with the window.
    pub fn own(running: RunningProxy, runtime: tokio::runtime::Runtime, waker: impl Fn() + Send + 'static) -> io::Result<WinState> {
        let dir = running.session().dir().to_path_buf();
        let status = Status {
            origin: Origin::Own,
            address: running.http_addr().to_string(),
            socks: running.socks_addr().map(|addr| addr.to_string()),
            api: running.api_addr().map(|addr| format!("http://{addr}")),
            ..Status::default()
        };
        let feed = Feed::start(Source::Own(running), waker);
        let mut own = WinState { model: Model::open(&dir)?, feed, status, _runtime: Some(runtime), ..WinState::default() };
        // The system may have been left pointing at this port by a proxy before this one.
        own.refresh_status();
        Ok(own)
    }

    /// Lets go of the runtime the window's own proxy ran on, once that proxy has stopped.
    pub(crate) fn drop_runtime(&mut self) {
        self._runtime = None;
    }

    /// Asks the proxy that is followed what it is now (`status`): its Data API, its SOCKS
    /// port, whether the system points at it. Beside what the proxy says of the system
    /// proxy counts what is saved in the window's own config directory: the two are the
    /// same directory unless the proxy was started with another.
    ///
    /// The proxy is asked here, on the caller's thread, for no longer than the control
    /// socket's timeout: for a window that is starting or has just got its proxy. Where a
    /// person is waiting (the menu), [`WinState::refresh_status_soon`] asks on a worker.
    pub fn refresh_status(&mut self) {
        let asked = self.proxy().map(|(control, _)| control::request(&control, "status"));
        if let Some(Err(e)) = &asked
            && e.kind() == io::ErrorKind::TimedOut
        {
            self.status.error = e.to_string();
        }
        let said = asked.and_then(Result::ok).filter(|said| said["ok"] == true);
        if said.is_none() {
            // Asked and not answered: nothing is known of a bridge, or of WireGuard.
            self.status.bridge = None;
            self.status.wireguard = None;
        }
        self.apply_status(said.as_ref());
    }

    /// [`WinState::refresh_status`] without waiting: what is saved in the window's own
    /// config directory counts at once, and the proxy is asked on a worker; what it says
    /// is taken when it has said it. A proxy that does not answer is said in the status
    /// line after the timeout.
    pub fn refresh_status_soon(&mut self) {
        self.apply_status(None);
        if let Some((control, _)) = self.proxy() {
            self.jobs.status(control);
        }
    }

    /// Whether the saved state in the window's config directory says the system points at
    /// the proxy that is shown. Without a proxy here there is no address to compare with:
    /// whatever is saved then is still to be put back, and counts. `None` without a
    /// config directory.
    fn saved_points_here(&self) -> Option<bool> {
        self.config_dir.as_ref().map(|dir| match self.status.address.parse::<SocketAddr>() {
            Ok(http) => sysproxy::points_at(dir, http),
            Err(_) => sysproxy::status(dir).is_some(),
        })
    }

    /// Takes what the proxy said of itself (`status`), when it said anything, and what is
    /// saved of the system proxy.
    pub(crate) fn apply_status(&mut self, said: Option<&serde_json::Value>) {
        let saved = self.saved_points_here();
        if let Some(said) = &said {
            let text = |key: &str| said[key].as_str().map(str::to_string);
            (self.status.api, self.status.socks) = (text("api"), text("socks"));
        }
        match &said {
            Some(said) => {
                self.status.bridge = Some(&said["bridge"]).filter(|bridge| bridge.is_object()).map(|bridge| BridgeStatus {
                    addr: bridge["addr"].as_str().unwrap_or_default().to_string(),
                    connected: bridge["connected"] == true,
                    browser: bridge["browser"].as_str().map(str::to_string),
                });
                self.status.wireguard = WgStatus::of(&said["wireguard"]);
                self.status.auto_save = AutoSaveStatus::of(&said["auto_save"]);
                self.status.mirror = MirrorStatus::of(&said["mirror"]);
                self.status.h3 = said["quic"]["h3"].as_str().map(str::to_string);
                let list = |key: &str| said[key].as_array().cloned().unwrap_or_default();
                self.status.reverse = list("reverse")
                    .iter()
                    .map(|reverse| (reverse["listen"].as_str().unwrap_or_default().to_string(), reverse["target"].as_str().unwrap_or_default().to_string(), reverse["keep_host"] == true))
                    .collect();
                self.status.forward = list("forward").iter().map(|forward| (forward["listen"].as_str().unwrap_or_default().to_string(), forward["target"].as_str().unwrap_or_default().to_string())).collect();
            }
            // Without a proxy to ask there is no bridge either, and no WireGuard.
            None if self.proxy().is_none() => {
                (self.status.bridge, self.status.wireguard) = (None, None);
                (self.status.auto_save, self.status.mirror, self.status.h3) = (None, None, None);
                (self.status.reverse, self.status.forward) = (Vec::new(), Vec::new());
            }
            // A proxy that is being asked on a worker: what it said last stands until it
            // has answered ([`WinState::refresh_status_soon`]).
            None => {}
        }
        if said.is_some() || saved.is_some() {
            self.status.system_proxy = said.is_some_and(|said| said["system_proxy"] == true) || saved == Some(true);
        }
    }

    /// What the window does when the app quits, in this order: the system's proxy
    /// settings are put back when they point at the window's own proxy (through the runner
    /// the window was given), the open drafts are written, and the proxy the window
    /// started is stopped in order (what is in flight gets its end on record, a WebSocket
    /// its close line, the control socket's file goes); a proxy that is only followed is
    /// let go of. Returns what there is to say about it, for stderr: the window is gone.
    ///
    /// The toolkit ends the process when its quit hooks have run, without dropping
    /// anything, so nothing here may be left to a destructor. And nothing here waits for
    /// good: putting the system proxy back is given `within`, stopping the proxy what is
    /// left of that and a second at least.
    pub fn quit(&mut self, within: std::time::Duration) -> Vec<String> {
        use std::sync::mpsc::channel;
        let deadline = std::time::Instant::now() + within;
        let left = || deadline.saturating_duration_since(std::time::Instant::now());
        let mut said = Vec::new();

        // First, while the proxy still answers: the system is not left pointing at a port
        // that is closed.
        if self.status.origin == Origin::Own
            && let (Some(runners), Some(dir)) = (self.runners.clone(), self.config_dir.clone())
            && let Ok(http) = self.status.address.parse::<SocketAddr>()
            && sysproxy::points_at(&dir, http)
        {
            let (done, put_back) = channel();
            let spawned = std::thread::Builder::new().name("geist-quit".into()).spawn(move || {
                let _ = done.send(runners().and_then(|mut runner| sysproxy::off(&dir, &mut *runner)));
            });
            let again = "`geist system-proxy off` puts it back";
            match spawned.map_err(|e| e.to_string()).and_then(|_| put_back.recv_timeout(left()).map_err(|_| format!("not within {} s", within.as_secs_f32()))) {
                Ok(Ok(_)) => {
                    self.status.system_proxy = false;
                    said.push("system proxy off: the network services have what they had before".to_string());
                }
                Ok(Err(e)) => said.push(format!("the system proxy could not be put back ({e}): the system still points at {http}, where nothing listens now; {again}")),
                Err(why) => said.push(format!("the system proxy was not put back ({why}): the system still points at {http}, where nothing listens now; {again}")),
            }
        }

        // What was typed last.
        self.compose.flush(None);

        // A browser the window launched, while its proxy still answers.
        if let Some(line) = self.quit_launched_browser(left().max(std::time::Duration::from_secs(1))) {
            said.push(line);
        }

        // The proxy: stopped on its runtime, and waited for on a thread that can be given up on.
        if self.feed.control().is_some() || self._runtime.is_some() {
            let own = self.status.origin == Origin::Own;
            let feed = std::mem::replace(&mut self.feed, Feed::start(Source::Closed, || {}));
            let runtime = self._runtime.take();
            let (done, stopped) = channel();
            let spawned = std::thread::Builder::new().name("geist-quit".into()).spawn(move || {
                // Letting go of the feed stops a proxy of the window's own and waits until it has.
                drop(feed);
                if let Some(runtime) = runtime {
                    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
                }
                let _ = done.send(());
            });
            let wait = left().max(std::time::Duration::from_secs(1));
            if spawned.is_err() || stopped.recv_timeout(wait).is_err() {
                if own {
                    said.push(format!("the proxy on {} did not stop within {} s: what was in flight may have no end on record", self.status.address, wait.as_secs_f32()));
                }
            } else {
                self.model.set_stopped();
            }
        }
        said
    }

    /// A window with nothing in it but the reason.
    pub fn failed(error: String) -> WinState {
        WinState { status: Status { error, ..Status::default() }, ..WinState::default() }
    }

    /// Shows the session in `dir` instead of what is shown now. A proxy that was followed
    /// is let go of; the window's own is stopped. A directory that is no session leaves
    /// everything as it is and is said in the status line.
    ///
    /// While the system's proxy settings point at the window's own proxy it is refused, as
    /// stopping that proxy is: the system would be left pointing at a port nobody listens on.
    pub fn open_session(&mut self, dir: &Path) {
        self.menu = false;
        if self.status.origin == Origin::Own && self.proxy().is_some() && (self.status.system_proxy || self.saved_points_here() == Some(true)) {
            self.status.system_proxy = true;
            self.status.error = "the system proxy points at this proxy, which opening a session would stop: switch it off first (Menu, System proxy), then open the session".into();
            return;
        }
        match WinState::of_session(dir) {
            Ok(opened) => {
                self.replace_session(opened);
                // What is saved of the system proxy is not the session's: it still counts.
                self.apply_status(None);
            }
            Err(e) => self.status.error = e.to_string(),
        }
    }

    /// Shows what `opened` shows — its session, its proxy — and keeps everything that is
    /// the window's own: the view, the Compose tab, the workers.
    pub fn replace_session(&mut self, opened: WinState) {
        let WinState { model, feed, status, _runtime, scene, .. } = opened;
        // The feed first: a proxy of the window's own stops on its runtime, which goes after.
        self.feed = feed;
        self._runtime = _runtime;
        self.model = model;
        self.status = status;
        self.scene = scene.or(self.scene.take());
        self.filter = TextEdit::new("");
        self.selected = None;
        self.also.clear();
        self.select_when_there.clear();
        self.context = None;
        self.repeat_dialog = None;
        self.har_export = None;
        self.menu = false;
        // What was found was found in the session that was shown.
        self.find = None;
        self.certificate = None;
        // The devices are another proxy's now, or nobody's.
        self.devices.forget();
        // The rules and what is held are another proxy's now, or nobody's.
        self.rules = Default::default();
        self.held = Default::default();
        self.detail.view.rules = Default::default();
        *self.rows_cache.borrow_mut() = None;
        self.content_types.borrow_mut().clear();
        self.columns_menu = None;
        // The pane's workers go on waking this window.
        self.detail = Pane::with_waker(self.detail.waker());
    }

    /// What wakes the window from another thread: given to everything that works there.
    pub fn set_waker(&mut self, waker: detail::Waker) {
        self.detail.set_waker(waker.clone());
        self.compose.set_waker(waker.clone());
        self.jobs.waker = Some(waker);
    }

    pub fn run_state(&self) -> RunState {
        match self.status.origin {
            Origin::None => RunState::Idle,
            Origin::Session => RunState::ReadOnly,
            Origin::Attached | Origin::Own if self.model.stopped() => RunState::Stopped,
            Origin::Attached | Origin::Own if self.model.recording() => RunState::Recording,
            Origin::Attached | Origin::Own => RunState::Paused,
        }
    }

    /// Pause and resume: tells the proxy to stop or start recording, as `geist
    /// record off|on` does, and shows what it answered.
    pub fn toggle_recording(&mut self) {
        let on = match self.run_state() {
            RunState::Recording => false,
            RunState::Paused => true,
            RunState::Stopped | RunState::ReadOnly | RunState::Idle => {
                self.status.error = "no proxy is running here: there is nothing to pause".into();
                return;
            }
        };
        let Some(control) = self.feed.control() else {
            self.status.error = "this proxy has no control socket: it cannot be paused from here".into();
            return;
        };
        // Asked on a worker: a proxy that is stuck must not hold the window. What it
        // answered is shown when it has ([`WinState::recording_switched`]).
        self.status.error.clear();
        self.jobs.record(control.to_path_buf(), on);
    }

    /// What the proxy on `control` answered to `record`: whether it records now, or why
    /// nothing was switched.
    pub(crate) fn recording_switched(&mut self, control: &Path, result: Result<bool, String>) {
        // The answer of a proxy the window has let go of meanwhile says nothing about this one.
        if self.feed.control() != Some(control) {
            return;
        }
        match result {
            Ok(now) => {
                // What the index is about to say; said twice, it changes nothing.
                self.model.apply_line(&json!({"kind": "recording", "on": now}).to_string());
                self.status.error.clear();
            }
            Err(why) => self.status.error = format!("recording was not switched: {why}"),
        }
    }

    /// Selects an exchange, or nothing, and writes that to `marks.json`: the Data API's
    /// `?selected` is what is selected here.
    pub fn select(&mut self, seq: Option<u64>) {
        if seq.is_some_and(|seq| self.model.entry(seq).is_none()) || (self.selected == seq && self.also.is_empty()) {
            return;
        }
        self.also.clear();
        self.set_selected(seq);
    }

    /// Everything that is selected, in the order it was recorded in.
    pub fn selection(&self) -> Vec<u64> {
        let mut all: BTreeSet<u64> = self.also.clone();
        all.extend(self.selected);
        all.into_iter().collect()
    }

    /// Selects these exchanges; the first is the one the detail pane shows.
    pub fn select_many(&mut self, seqs: &[u64]) {
        let there: Vec<u64> = seqs.iter().copied().filter(|seq| self.model.entry(*seq).is_some()).collect();
        self.also = there.iter().skip(1).copied().collect();
        self.set_selected(there.first().copied());
    }

    /// A press on a row with the command key held: the row joins the selection or leaves it.
    pub fn toggle_selected(&mut self, seq: u64) {
        if self.model.entry(seq).is_none() {
            return;
        }
        let mut all = self.selection();
        match all.iter().position(|have| *have == seq) {
            Some(at) => {
                all.remove(at);
            }
            None => all.push(seq),
        }
        // The pane stays on what it showed while that is still selected.
        let shown = self.selected.filter(|shown| all.contains(shown)).or(if all.contains(&seq) { Some(seq) } else { all.first().copied() });
        self.also = all.into_iter().filter(|have| Some(*have) != shown).collect();
        self.set_selected(shown);
    }

    /// A press on a row with the shift key held: everything the list shows from the
    /// selected row to this one.
    pub fn select_through(&mut self, seq: u64) {
        let Some(from) = self.selected else { return self.select(Some(seq)) };
        let rows = self.rows();
        let shown: Vec<u64> = rows.iter().filter_map(|row| if let Row::Entry { seq, .. } = row { Some(*seq) } else { None }).collect();
        let (Some(a), Some(b)) = (shown.iter().position(|have| *have == from), shown.iter().position(|have| *have == seq)) else { return self.select(Some(seq)) };
        self.also = shown[a.min(b)..=a.max(b)].iter().copied().filter(|have| *have != from).collect();
        self.set_selected(Some(from));
    }

    fn set_selected(&mut self, seq: Option<u64>) {
        if self.selected != seq {
            // Which message of a WebSocket is open is said of one exchange, not of the next;
            // and every exchange is first shown as it came, not as the rules left it.
            self.detail.view.message = None;
            (self.detail.view.request_changed, self.detail.view.response_changed) = (false, false);
            // A hold that was shown without a row gives way to the row that was chosen.
            self.held.pinned = None;
        }
        self.selected = seq;
        self.sync_hold();
        // Nothing is open: there is no session to write it to.
        if self.model.dir().as_os_str().is_empty() {
            return;
        }
        let selection = self.selection();
        match marks::update(self.model.dir(), |marks| marks.selection = selection) {
            Ok(marks) => self.model.set_marks(marks),
            Err(e) => self.status.error = format!("the selection could not be written to marks.json: {e}"),
        }
    }

    /// Says `change` about everything that is selected, in `marks.json`: where the command
    /// line and the Data API read it (`?bookmarked`, `?highlighted`).
    pub fn mark(&mut self, change: MarkChange) {
        self.context = None;
        let selection = self.selection();
        if selection.is_empty() || self.model.dir().as_os_str().is_empty() {
            return;
        }
        let marked = marks::update(self.model.dir(), |marks| {
            let has = |marks: &marks::Marks, seq: &u64, of: fn(&marks::Mark) -> bool| marks.entries.get(seq).is_some_and(of);
            // A switch for several rows: on for all unless all are on already.
            let on = match change {
                MarkChange::Bookmark => !selection.iter().all(|seq| has(marks, seq, |mark| mark.bookmark)),
                MarkChange::Strike => !selection.iter().all(|seq| has(marks, seq, |mark| mark.strike)),
                MarkChange::Highlight(_) => true,
            };
            for seq in &selection {
                let mark = marks.entries.entry(*seq).or_default();
                match change {
                    MarkChange::Bookmark => mark.bookmark = on,
                    MarkChange::Strike => mark.strike = on,
                    MarkChange::Highlight(colour) => mark.highlight = colour.map(str::to_string),
                }
            }
        });
        match marked {
            Ok(marks) => {
                self.model.set_marks(marks);
                self.status.error.clear();
            }
            Err(e) => self.status.error = format!("the marks could not be written to marks.json: {e}"),
        }
    }

    /// What `key`, typed with nothing held, says about the selected rows: `b` bookmarks,
    /// `s` strikes through, `1` to `8` highlight in the order of [`marks::COLOURS`], `0`
    /// takes the colour off.
    fn mark_of_key(key: &str) -> Option<MarkChange> {
        match key {
            "b" => Some(MarkChange::Bookmark),
            "s" => Some(MarkChange::Strike),
            "0" => Some(MarkChange::Highlight(None)),
            digit => {
                let n: usize = digit.parse().ok().filter(|_| digit.len() == 1)?;
                marks::COLOURS.get(n.checked_sub(1)?).map(|colour| MarkChange::Highlight(Some(colour)))
            }
        }
    }

    /// `mod+f`: Find, open under the list with the focus in its field.
    pub fn open_find(&mut self) {
        self.screen = Screen::Traffic;
        self.menu = false;
        self.context = None;
        self.find.get_or_insert_with(Find::new);
        self.focus = Some(FIND_KEY);
    }

    pub fn close_find(&mut self) {
        // Dropped, its search ends.
        self.find = None;
    }

    /// What Find's field says has changed: what was found is forgotten, and the session is
    /// searched for what it says now.
    pub fn find_changed(&mut self) {
        let dir = self.model.dir().to_path_buf();
        let waker = self.jobs.waker.clone();
        let Some(find) = &mut self.find else { return };
        if let Some(search) = &mut find.search {
            search.cancel();
        }
        (find.hits, find.at, find.capped) = (Vec::new(), None, false);
        let needle = find.query.text.to_string();
        find.search = (!needle.is_empty() && !dir.as_os_str().is_empty()).then(|| {
            Search::start(dir, needle, find.case_sensitive, move || {
                if let Some(wake) = &waker {
                    wake();
                }
            })
        });
    }

    /// Whether capitals and small letters are told apart; the session is searched again.
    pub fn toggle_find_case(&mut self) {
        if let Some(find) = &mut self.find {
            find.case_sensitive = !find.case_sensitive;
        }
        self.find_changed();
    }

    /// Takes what the search has found. True when something changed.
    fn take_hits(&mut self) -> bool {
        let Some(find) = &mut self.find else { return false };
        let Some(search) = &mut find.search else { return false };
        let found = search.poll();
        let changed = !found.is_empty() || search.done();
        find.hits.extend(found);
        find.capped = search.capped();
        if search.done() {
            find.search = None;
        }
        changed
    }

    /// Selects the exchange of hit `at` and opens the tab the hit is in.
    pub fn open_hit(&mut self, at: usize) {
        let Some(hit) = self.find.as_ref().and_then(|find| find.hits.get(at)).cloned() else { return };
        if self.model.entry(hit.seq).is_none() {
            self.status.error = format!("exchange {} is not in the list yet", hit.seq);
            return;
        }
        self.select(Some(hit.seq));
        self.reveal = true;
        if let Some(find) = &mut self.find {
            find.at = Some(at);
        }
        // A viewer that shows the body is kept; one that shows something else gives way.
        let body = |viewer: Viewer| if matches!(viewer, Viewer::Headers | Viewer::Query) { Viewer::Text } else { viewer };
        let view = &mut self.detail.view;
        self.tab = match hit.place {
            Place::Url => Tab::Overview,
            Place::RequestHeader => {
                view.request = Viewer::Headers;
                Tab::Request
            }
            Place::RequestBody => {
                view.request = body(view.request);
                Tab::Request
            }
            Place::ResponseHeader => {
                view.response = Viewer::Headers;
                Tab::Response
            }
            Place::ResponseBody => {
                view.response = body(view.response);
                Tab::Response
            }
            Place::WebSocket => {
                view.message = hit.message;
                Tab::WebSocket
            }
        };
    }

    /// The hit after the one that is open (the first when none is), opened: what Enter in
    /// Find's field does. After the last comes the first.
    pub fn next_hit(&mut self) {
        let Some(find) = &self.find else { return };
        if !find.hits.is_empty() {
            self.open_hit(find.at.map_or(0, |at| (at + 1) % find.hits.len()));
        }
    }

    /// Menu, Certificate…: where the proxy's certificate authority is to be had.
    pub fn open_certificate(&mut self) {
        self.menu = false;
        self.certificate = Some(Certificate::of(self.config_dir.as_deref()));
    }

    /// Menu, Chrome extension…: how the extension is connected, and whether one is.
    pub fn open_extension(&mut self) {
        self.menu = false;
        // Asked on a worker: the panel opens whether or not the proxy answers.
        self.refresh_status_soon();
        self.extension = Some(Extension::of(self.config_dir.as_deref()));
    }

    /// Why a request cannot be handed to Chrome just now, in words for the person; `None`
    /// when an extension is connected to the running proxy's bridge.
    pub fn chrome_unavailable(&self) -> Option<String> {
        // The status has a bridge only when a running proxy said so.
        match (&self.status.bridge, self.proxy()) {
            (Some(bridge), _) if bridge.connected => None,
            (Some(_), _) => Some("No Chrome extension is connected. Menu, Chrome extension… says how to connect one.".into()),
            (None, Some(_)) => Some("The proxy that is running has no bridge to the Chrome extension: start it with `geist run --bridge` (the window's own proxy has one).".into()),
            (None, None) => Some("No proxy is running here, and Chrome is asked through the proxy.".into()),
        }
    }

    /// Hides everything recorded so far. No file is deleted.
    pub fn clear(&mut self) {
        self.select(None);
        self.model.clear();
    }

    /// The lines of the list, built once for each state of what they depend on.
    pub fn rows(&self) -> Rc<Vec<Row>> {
        let key: RowsKey = (self.model.version(), self.view, self.filter.text.to_string());
        if let Some((have, rows)) = self.rows_cache.borrow().as_ref()
            && *have == key
        {
            return rows.clone();
        }
        let rows = Rc::new(self.model.rows(self.view, &Filter::parse(&key.2)));
        *self.rows_cache.borrow_mut() = Some((key, rows.clone()));
        rows
    }

    /// How many exchanges the list shows, and how many there are.
    pub fn shown(&self) -> (usize, usize) {
        // What the filter leaves, whether or not a folded node hides it: a client's line
        // counts what is under it.
        let shown = match self.view {
            View::Sequence => self.rows().len(),
            View::Structure => self.rows().iter().map(|row| if let Row::Client { count, .. } = row { *count } else { 0 }).sum(),
        };
        (shown, self.model.len())
    }

    /// Which line of the list the selected exchange is on, when it is on one.
    pub fn selected_row(&self) -> Option<usize> {
        let selected = self.selected?;
        self.rows().iter().position(|row| matches!(row, Row::Entry { seq, .. } if *seq == selected))
    }

    /// Takes what the feed has. True when something changed.
    pub fn pump(&mut self) -> bool {
        let mut changed = false;
        while let Some(event) = self.feed.poll() {
            feed::apply(&mut self.model, event);
            changed = true;
        }
        // A proxy that has stopped listens for no device.
        if self.model.stopped() && self.status.wireguard.is_some() {
            self.status.wireguard = None;
            self.devices.state = crate::devices_ui::WgState::Unknown;
            changed = true;
        }
        // A hold began or ended: the proxy is asked what it holds now.
        self.follow_holds();
        let done = self.take_done();
        self.sync_hold();
        changed | done | self.take_hits()
    }

    /// The keys of the two tabs: `mod+enter` sends, `mod+s` saves, `mod+t` opens a new
    /// draft and `mod+w` closes the one in front (Compose); `mod+r` repeats what is selected
    /// and `mod+e` opens it in Compose (Traffic); `mod+f` opens Find and `mod+shift+t`
    /// brings back the draft that was closed last (both). True when the key was one of these.
    pub fn shortcut(&mut self, event: &KeyEvent) -> bool {
        let mods = event.mods;
        if !mods.cmd || mods.alt || self.repeat_dialog.is_some() || self.certificate.is_some() || self.devices.page.is_some() || self.browser.sheet.is_some() {
            return false;
        }
        // Over a rule that is being edited, `mod+enter` saves it and nothing else is asked.
        if self.rules.panel.is_some() {
            let saves = !mods.shift && event.key == Key::Enter && self.rules.form().is_some();
            if saves {
                self.save_rule();
            }
            return saves;
        }
        if mods.shift {
            // With no draft to bring back the key is nobody's.
            if event.key != Key::Command('t') || !self.compose.reopen_closed() {
                return false;
            }
            self.screen = Screen::Compose;
            self.focus = Some(crate::compose::view::URL_KEY);
            return true;
        }
        match (self.screen, &event.key) {
            (_, Key::Command('f')) => self.open_find(),
            (Screen::Compose, Key::Enter) if self.compose.current().is_some() => self.send_draft(),
            // The held exchange that is shown goes on, with what was changed.
            (Screen::Traffic, Key::Enter) if self.shown_item().is_some() => {
                if let Some(id) = self.shown_item().map(|item| item.id) {
                    self.execute_held(id);
                }
            }
            (Screen::Compose, Key::Command('s')) if self.compose.current().is_some() => self.compose.save_current(0),
            (_, Key::Command('t')) => {
                self.screen = Screen::Compose;
                self.compose.new_draft();
                self.focus = Some(crate::compose::view::URL_KEY);
            }
            // With no draft open the key is the window's own: it closes it.
            (Screen::Compose, Key::Command('w')) if self.compose.current().is_some() => self.compose.close(self.compose.active),
            (Screen::Traffic, Key::Command('r')) if !self.selection().is_empty() => self.repeat_selected(),
            (Screen::Traffic, Key::Command('e')) if self.selected.is_some() => {
                if let Some(seq) = self.selected {
                    self.edit_in_compose(seq);
                }
            }
            _ => return false,
        }
        true
    }

    /// A key nobody else wanted. Up and down move the selection through the rows the list
    /// shows; `b`, `s` and `0` to `8` mark what is selected. True when the key was the
    /// list's.
    pub fn key(&mut self, event: &KeyEvent) -> bool {
        if event.mods != Mods::default() {
            return false;
        }
        let down = match &event.key {
            Key::Down => true,
            Key::Up => false,
            Key::Text(key) => {
                // With nothing selected there is nothing to mark.
                let Some(change) = Self::mark_of_key(key).filter(|_| self.selected.is_some()) else { return false };
                self.mark(change);
                return true;
            }
            _ => return false,
        };
        let rows = self.rows();
        let entries = || rows.iter().filter_map(|row| if let Row::Entry { seq, .. } = row { Some(*seq) } else { None });
        let next = match (self.selected, self.selected_row()) {
            // From its line to the next line that is an exchange.
            (Some(_), Some(at)) => {
                let seq_of = |row: &Row| if let Row::Entry { seq, .. } = row { Some(*seq) } else { None };
                if down { rows[at + 1..].iter().find_map(seq_of) } else { rows[..at].iter().rev().find_map(seq_of) }
            }
            // The selected one is not shown (filtered out, folded away): from where it
            // would be to the nearest one that is.
            (Some(selected), None) => {
                if down {
                    entries().find(|seq| *seq > selected).or_else(|| entries().last())
                } else {
                    entries().filter(|seq| *seq < selected).last().or_else(|| entries().next())
                }
            }
            (None, _) => {
                if down {
                    entries().next()
                } else {
                    entries().last()
                }
            }
        };
        if let Some(next) = next {
            self.select(Some(next));
        }
        true
    }
}

/// Where the list must scroll to so that line `row` is in sight, when it is not: just far
/// enough, to the top for a line above, to the bottom for one below.
pub fn scroll_for(row: usize, row_height: f32, offset: f32, viewport: f32) -> Option<f32> {
    if viewport <= 0.0 {
        return None;
    }
    let top = row as f32 * row_height;
    if top < offset {
        Some(top)
    } else if top + row_height > offset + viewport {
        Some(top + row_height - viewport)
    } else {
        None
    }
}

pub fn size_label(bytes: u64) -> String {
    match bytes {
        b if b < 1024 => format!("{b} B"),
        b if b < 1024 * 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        b => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
    }
}

pub fn duration_label(ms: u64) -> String {
    match ms {
        ms if ms < 1000 => format!("{ms} ms"),
        ms if ms < 10_000 => format!("{:.2} s", ms as f64 / 1000.0),
        ms if ms < 60_000 => format!("{:.1} s", ms as f64 / 1000.0),
        ms => format!("{} min {} s", ms / 60_000, ms / 1000 % 60),
    }
}

/// The line under the URL: how it went and how it travelled,
/// `200 · 182 ms · 1.2 KB · h2 · mirrored`.
pub fn summary(e: &Entry, stopped: bool) -> String {
    let mut parts = Vec::new();
    parts.push(match e.status {
        _ if e.in_flight && stopped => "unfinished: the proxy stopped first".to_string(),
        _ if e.in_flight => "in flight".to_string(),
        Some(status) if !e.outcome.starts_with("failed") => status.to_string(),
        Some(status) => format!("{status} · {}", e.outcome),
        None => e.outcome.clone(),
    });
    if let Some(ms) = e.took_ms {
        parts.push(duration_label(ms));
    }
    if e.res_bytes > 0 {
        parts.push(size_label(e.res_bytes));
    }
    if e.proto != "tunnel" && !e.proto.is_empty() {
        parts.push(e.proto_short().to_string());
    }
    if !e.identity.is_empty() {
        parts.push(e.identity.clone());
    }
    if e.outcome == "incomplete" {
        parts.push("incomplete".to_string());
    }
    if e.ws {
        parts.push("WebSocket".to_string());
    }
    parts.join(" · ")
}

/// The ink of an exchange's status: how it went, at a glance.
pub fn outcome_ink(ui: &Ui, e: &Entry) -> Color {
    match e.status {
        _ if e.outcome.starts_with("failed") => ui.accent_red,
        Some(status) if status >= 500 => ui.accent_red,
        Some(status) if status >= 400 => ui.accent_amber,
        Some(status) if status >= 300 => ui.accent_purple,
        Some(_) => ui.accent_green,
        None => ui.text_muted,
    }
}

// ── The frame ───────────────────────────────────────────────────────────────────────────────

/// Called at the start of every frame.
pub fn poll(s: &mut WinState, clock: f64, tx: &mut Tx) -> bool {
    let mut changed = s.pump();
    if rune::is_headless() {
        return changed;
    }
    // What was typed into a draft is written a moment later, not with every key.
    s.compose.flush(Some(clock));
    if std::mem::take(&mut s.reveal) {
        let [offset, viewport] = s.scroll.get();
        if let Some(y) = s.selected_row().and_then(|row| scroll_for(row, ROW_H, offset, viewport)) {
            tx.scroll_to_y(list::SCROLL_KEY, y);
        }
    }
    if let Some(key) = s.focus.take() {
        tx.focus(key, false);
    }
    // An answer that is on its way is looked at again before long: its record grows
    // without the index saying so.
    if s.screen == Screen::Compose && s.answer_in_flight() && clock - s.answer_seen >= 0.4 {
        s.answer_seen = clock;
        changed = true;
        tx.wake_after(std::time::Duration::from_millis(400));
    }
    // Whether an extension is connected changes without the window's doing: while that is
    // on show (the panel, a draft in Compose), the proxy is asked now and then: on a worker,
    // so that a proxy that says nothing does not hold the window (what it answers wakes it).
    if (s.extension.is_some() || s.screen == Screen::Compose) && s.proxy().is_some() && clock - s.bridge_read >= 2.0 {
        s.bridge_read = clock;
        s.refresh_status_soon();
        tx.wake_after(std::time::Duration::from_secs(2));
    }
    // The devices and how WireGuard stands change without the window's doing (a handshake,
    // traffic, the command line): asked now and then while the panel is open. On a worker.
    if s.devices.page.is_some() && s.proxy().is_some() && clock - s.devices.read_at >= 2.0 {
        s.devices.read_at = clock;
        s.read_devices();
        tx.wake_after(std::time::Duration::from_secs(2));
    }
    // The rules are the command line's to change too: the proxy is asked for them now and
    // then while they are on show, more often while a list of them is open. On a worker.
    if s.proxy().is_some() && (s.rules.panel.is_some() || s.screen == Screen::Traffic) {
        let every = if s.rules.panel.is_some() { 2.0 } else { 5.0 };
        if clock - s.rules.read_at >= every {
            s.rules.read_at = clock;
            s.read_rules();
            tx.wake_after(std::time::Duration::from_secs_f64(every));
        }
    }
    // What is held changes without the window's doing (a hold ends by itself, or from the
    // command line), and an exchange that is not recorded is held without a line to say so.
    if s.watches_holds() && clock - s.held.read_at >= 2.0 {
        s.held.read_at = clock;
        s.read_held();
        tx.wake_after(std::time::Duration::from_secs(2));
    }
    // The pane of a held exchange counts down the time it has left.
    if s.screen == Screen::Traffic && s.shown_item().is_some() && clock - s.held.ticked_at >= 1.0 {
        s.held.ticked_at = clock;
        changed = true;
        tx.wake_after(std::time::Duration::from_secs(1));
    }
    // The marks are the command line's to change too; a look now and then is enough.
    if clock - s.marks_read >= 1.0 {
        s.marks_read = clock;
        let before = s.model.version();
        s.model.reload_marks();
        changed |= s.model.version() != before;
        tx.wake_after(std::time::Duration::from_secs(1));
    }
    changed
}

/// The keys that work wherever the focus is, a text field included. True when the key was
/// one of them.
pub fn shortcut(s: &mut WinState, event: &KeyEvent, tx: &mut Tx) -> bool {
    if tx.key_repeat() || !s.shortcut(event) {
        return false;
    }
    if let Some(key) = s.focus.take() {
        tx.focus(key, false);
    }
    true
}

pub fn on_key(s: &mut WinState, event: &KeyEvent, tx: &mut Tx) -> bool {
    // The arrows are the list's, and the list is not in sight in Compose.
    if s.screen != Screen::Traffic || s.repeat_dialog.is_some() || s.rules.panel.is_some() || s.devices.page.is_some() || s.browser.sheet.is_some() || !s.key(event) {
        return false;
    }
    let [offset, viewport] = s.scroll.get();
    if let Some(y) = s.selected_row().and_then(|row| scroll_for(row, ROW_H, offset, viewport)) {
        tx.scroll_to_y(list::SCROLL_KEY, y);
    }
    true
}

pub fn view(s: &WinState, cx: &mut Cx<WinState>) -> El {
    let ui = Rc::new(Ui::new());
    // The keyboard's focus in the accent, where AppKit would draw it in the system's: as
    // wide, and as translucent.
    cx.focus_ring(3.0, 0.0, ui.accent.alpha(0.5));
    let mut layer = Vec::new();
    // How much there is to divide: the page as layout has it in this frame, so that a window
    // made smaller is divided anew in the frame it lands in (the view runs again in the same
    // frame when the page's size has changed), and as last measured for the drags.
    let page = match s.screen {
        Screen::Traffic => "page-traffic",
        Screen::Compose => "page-compose",
    };
    let sizes = s.sizes_now(cx.layout_size(page));
    let measured = |page: El| page.on_layout(|s: &mut WinState, rect: [f32; 4]| s.sizes.panes = [rect[2], rect[3]]);
    let panes = match s.screen {
        Screen::Traffic => {
            let below = s.detail_below();
            let mut left = col().key("traffic-left").min_w(0.0).min_h(0.0)
                .on_layout(|s: &mut WinState, rect: [f32; 4]| s.sizes.left = [rect[2], rect[3]])
                .child(list::list(s, &ui, sizes.left[0]));
            if let Some(find) = &s.find {
                let height = s.split_size_in(Handle::FindH, &sizes);
                left = left.child(list::find_panel(&ui, find).h(height))
                    .child(layout_ui::grip(s, &ui, Handle::FindH).pin(Some(0.0), None, Some(0.0), Some(height - (GRIP + 1.0) / 2.0)));
            }
            // The pane of the selected exchange, beside the list or under it.
            let pane = el().grow(1.0).min_w(0.0).min_h(0.0).child(detail(s, &ui));
            let (split, grip) = if below {
                let height = s.split_size_in(Handle::ListH, &sizes);
                (col().w_full().h_full().child(left.w_full().h(height)).child(pane.w_full()), layout_ui::grip_at_y(s, &ui, Handle::ListH, height))
            } else {
                let width = s.split_size_in(Handle::ListW, &sizes);
                (row().w_full().h_full().child(left.w(width).h_full()).child(pane.h_full()), layout_ui::grip_at_x(s, &ui, Handle::ListW, width))
            };
            measured(theme::swapped(page, el().w_full().grow(1.0).min_h(0.0).child(split).child(grip)))
        }
        Screen::Compose => measured(theme::swapped(page, crate::compose::view::screen(s, &ui, &mut layer, &sizes))),
    };
    if let (Screen::Traffic, Some(at)) = (s.screen, s.context) {
        layer.extend(crate::menu::context_menu(s, &ui, at));
    }
    if let (Screen::Traffic, Some(at)) = (s.screen, s.columns_menu) {
        layer.extend(list::columns_menu(s, &ui, at, sizes.left[0]));
    }
    if let Some(dialog) = &s.repeat_dialog {
        layer.push(crate::menu::repeat_dialog(&ui, dialog));
    }
    if let Some(panel) = &s.certificate {
        layer.push(crate::menu::certificate_panel(&ui, panel));
    }
    if let Some(panel) = &s.extension {
        layer.push(crate::menu::extension_panel(&ui, panel, s));
    }
    if let Some(page) = &s.devices.page {
        layer.push(crate::devices_view::panel(s, &ui, page));
    }
    if let Some(sheet) = &s.browser.sheet {
        layer.push(crate::browser_ui::panel(s, &ui, sheet));
    }
    if let Some(panel) = &s.rules.panel {
        layer.push(crate::rules_view::panel(s, &ui, panel));
    }
    if s.screen == Screen::Traffic && s.rules.throttle_menu {
        layer.push(crate::rules_view::throttle_menu(s, &ui));
    }
    if let Some(form) = &s.rules.throttle_form {
        layer.push(crate::rules_view::throttle_sheet(&ui, form));
    }
    if let Some(sheet) = &s.har_export {
        layer.push(crate::har_ui::export_sheet(s, &ui, sheet));
    }
    if s.listeners {
        layer.push(crate::listeners_ui::panel(s, &ui));
    }
    // What the window holds lands at once: a page, a tab's body, another exchange or draft
    // takes the place of what was there in the same frame. Left to itself the toolkit fades
    // every element in and out on a press and moves what it takes for the same element, so
    // that one page was seen travelling into the next. (Colours keep their springs, and
    // what is laid over the window, menus and dialogs, its own way of appearing.)
    let mut base = col().w_full().h_full().fill(ui.bg_primary).instant_changes()
        // Before any field takes a key: these work wherever the focus is.
        .on_key_preview(shortcut)
        .child(toolbar(s, &ui, &mut layer))
        .child(panes);
    // What changes the traffic stands under the traffic.
    if s.screen == Screen::Traffic {
        base = base.child(crate::rules_view::bar(s, &ui));
    }
    let base = base.child(status_line(s, &ui));
    rune_kit::root(base, layer)
}

/// One of the window's two pages, as a tab of the toolbar.
fn screen_tab(ui: &Ui, label: &str, screen: Screen, active: bool) -> El {
    let mut tab = el().key(format!("screen-{label}")).h(BAR_H).px(12.0).center()
        .hover(theme::ink().alpha(0.04))
        .cursor(Cursor::Pointer).role("tab").label(label).no_window_drag()
        .on_press(move |s: &mut WinState| s.screen = screen)
        .child(text(label).set_in(theme::heading()).color(if active { theme::ink() } else { ui.text_muted }));
    if active {
        tab = tab.child(el().pin(Some(10.0), None, Some(10.0), Some(0.0)).h(2.0).radius(1.0).fill(ui.accent));
    }
    tab
}

/// The recording light: what the proxy is doing, and a press to pause or resume it.
fn light(s: &WinState, ui: &Ui) -> El {
    let state = s.run_state();
    let tone = match state {
        RunState::Recording => Some(ui.accent_red),
        RunState::Paused => Some(ui.accent_amber),
        RunState::Stopped | RunState::ReadOnly | RunState::Idle => None,
    };
    let live = matches!(state, RunState::Recording | RunState::Paused);
    let mut chip = parts::status_chip(ui, tone, state.label()).key("record").role("button").label(state.label());
    if live {
        chip = chip.hover(theme::ink().alpha(0.05)).cursor(Cursor::Pointer)
            .help(if state == RunState::Recording { "Pause recording" } else { "Resume recording" })
            .on_press(|s: &mut WinState| s.toggle_recording());
    }
    chip
}

/// How the proxy stands, as chips: whether it records, where it listens, and what else is
/// worth a look (the system proxy when it points here, the Chrome extension, what is held).
fn state_chips(s: &WinState, ui: &Ui) -> El {
    let state = s.run_state();
    let mut chips = row().gap(S2).center_y().shrink().min_w(0.0).child(light(s, ui));
    if !s.status.address.is_empty() {
        // Where to point a program: a press copies it.
        chips = chips.child(row().key("address").h(24.0).px(8.0).gap(6.0).center_y().radius(R_M).hover(theme::ink().alpha(0.06)).hover_group()
            .cursor(Cursor::Pointer).role("button").label("Copy the proxy's address").help("Copy the proxy's address").no_window_drag()
            .on_press_tx(|s: &mut WinState, tx: &mut Tx| tx.copy(s.status.address.clone()))
            .child(text(s.status.address.clone()).set_in(theme::data()).color(if state == RunState::Stopped { ui.text_muted } else { ui.text_primary }))
            .child(icon(&parts::COPY, 12.0).color(ui.text_muted).group_opacity(0.0, 1.0)));
    }
    if s.system_busy || s.status.system_proxy {
        chips = chips.child(parts::status_chip(ui, Some(ui.accent_amber), if s.system_busy { "System proxy…" } else { "System proxy" }).key("toolbar-system-proxy")
            .help("The system's proxy settings point at this proxy. Menu, System proxy switches it off"));
    }
    if let Some(bridge) = &s.status.bridge {
        let (tone, label) = match (bridge.connected, &bridge.browser) {
            (true, Some(browser)) => (Some(ui.accent_green), browser.clone()),
            (true, None) => (Some(ui.accent_green), "Extension".to_string()),
            (false, _) => (None, "No extension".to_string()),
        };
        chips = chips.child(parts::status_chip(ui, tone, &label).key("toolbar-bridge").role("button").label("Chrome extension")
            .hover(theme::ink().alpha(0.05)).cursor(Cursor::Pointer)
            .help(if bridge.connected { "The Chrome extension is connected. Press for how it is set up" } else { "No Chrome extension is connected. Press for how to connect one" })
            .on_press(|s: &mut WinState| s.open_extension()));
    }
    if let Some(wireguard) = &s.status.wireguard {
        chips = chips.child(parts::status_chip(ui, Some(ui.accent_green), &wireguard.chip()).key("toolbar-wireguard").role("button").label("Devices")
            .hover(theme::ink().alpha(0.05)).cursor(Cursor::Pointer)
            .help(format!("WireGuard listens on {} (UDP) for devices. Press for the devices and their codes", wireguard.addr))
            .on_press(|s: &mut WinState| s.open_devices()));
    }
    // On the Traffic page the rules bar says what is held; here it is said where it is seen.
    let held = s.held_count();
    if held > 0 && s.screen == Screen::Compose {
        chips = chips.child(parts::status_chip(ui, Some(ui.accent_amber), &format!("{held} held")).key("toolbar-held").role("button").label("Show what is held")
            .hover(theme::ink().alpha(0.05)).cursor(Cursor::Pointer).help("Exchanges a breakpoint holds. Press to go to the next one")
            .on_press(|s: &mut WinState| s.show_next_held()));
    }
    chips
}

/// One half of the switch between the two views of the list.
fn segment(ui: &Ui, label: &str, view: View, active: bool) -> El {
    parts::segment(ui, label, active).on_press(move |s: &mut WinState| s.view = view)
}

fn toolbar(s: &WinState, ui: &Rc<Ui>, layer: &mut Vec<El>) -> El {
    let state = s.run_state();
    let screens = row().h_full().center_y()
        .child(screen_tab(ui, "Traffic", Screen::Traffic, s.screen == Screen::Traffic))
        .child(screen_tab(ui, "Compose", Screen::Compose, s.screen == Screen::Compose));
    let views = parts::track(ui)
        .child(segment(ui, "Structure", View::Structure, s.view == View::Structure))
        .child(segment(ui, "Sequence", View::Sequence, s.view == View::Sequence));

    let filter = row().key("filter").w(300.0).shrink().min_w(150.0).h(theme::FIELD_H).px(9.0).gap(7.0).center_y().radius(R_M).no_window_drag()
        .fill(ui.bg_primary).border(1.0, ui.border_subtle).hover_border(ui.accent.alpha(0.7))
        .child(icon(&parts::FILTER, 13.0).color(ui.text_muted))
        .child(text_input(&s.filter, theme::body()).single_line().grow(1.0).min_w(0.0).h(18.0)
            .cursor(Cursor::Text)
            .color(theme::ink()).placeholder("Filter: cart  host:example.com  -status:4xx", ui.text_faint).label("Filter")
            .on_edit(|s: &mut WinState| &mut s.filter));

    let live = matches!(state, RunState::Recording | RunState::Paused);
    let paused = state == RunState::Paused;
    let mut pause = parts::tool_icon(ui, if paused { &parts::PLAY } else { &parts::PAUSE }, if paused { "Resume recording" } else { "Pause recording" }, paused).key("pause");
    pause = if live { pause.on_press(|s: &mut WinState| s.toggle_recording()) } else { pause.opacity(0.4).disabled(true) };

    if s.menu {
        layer.push(menu(s, ui));
    }
    // The window's own buttons sit over the left end of this bar on macOS, so it starts
    // clear of them; the bar is also what the window is dragged by.
    let lead = if cfg!(target_os = "macos") { 80.0 } else { S3 };
    // What the bar holds differs from one screen to the other: what stays (Pause, Menu) is
    // at its new place at once, and what belongs to the list comes and goes with the list.
    let (views, filter) = (theme::swapped("toolbar-views", views), filter.transition(rune::Transition::none()));
    let sep = || el().w(1.0).h(18.0).fill(ui.border_subtle.alpha(0.7));
    let mut bar = row().key("toolbar").w_full().h(BAR_H).pl(lead).pr(S3).gap(S3).center_y().window_drag().motion(rune::Spring::NONE)
        .fill(ui.bg_secondary).border_sides([0.0, 0.0, 1.0, 0.0], ui.border)
        .child(screens)
        .child(sep())
        .child(state_chips(s, ui))
        .child(el().grow(1.0));
    // What sorts, filters and clears the list is the list's.
    if s.screen == Screen::Traffic {
        bar = bar.child(views).child(filter);
    }
    let mut tools = row().gap(6.0).center_y().child(pause);
    if s.screen == Screen::Traffic {
        let below = s.detail_below();
        tools = tools
            .child(parts::tool_icon(ui, &parts::CLEAR, "Clear: hide what was recorded so far; no file is deleted", false).key("clear").transition(rune::Transition::none())
                .on_press(|s: &mut WinState| s.clear()))
            .child(parts::tool_icon(ui, if below { &parts::PANEL_RIGHT } else { &parts::PANEL_BOTTOM }, if below { "Put the detail pane beside the list" } else { "Put the detail pane under the list" }, false)
                .key("detail-placement").transition(rune::Transition::none())
                .on_press(|s: &mut WinState| s.toggle_detail_placement()));
    }
    bar.child(tools.child(parts::tool_icon(ui, &parts::MENU, "Menu", s.menu).key(MENU_KEY).on_press(|s: &mut WinState| {
        s.menu = !s.menu;
        if s.menu {
            // What the menu says of the proxy is what the proxy says now: asked on a
            // worker, so that the menu opens whether or not the proxy answers.
            s.refresh_status_soon();
        }
    })))
}

const MENU_KEY: &str = "menu";

/// One line of the menu. A line that cannot be chosen now takes no press.
fn menu_item(ui: &Ui, label: &str, note: &str, enabled: bool) -> El {
    parts::menu_item(ui, label, note, enabled)
}

/// The toolbar's menu, open under its button.
fn menu(s: &WinState, ui: &Rc<Ui>) -> El {
    let api = s.status.api.clone();
    let open = menu_item(ui, "Open session…", "", true).on_press_tx(|s: &mut WinState, tx: &mut Tx| {
        s.menu = false;
        let options = FileDialogOptions { title: "Open a session directory".into(), directory: Some(session::default_sessions_dir()), ..FileDialogOptions::default() };
        tx.open_folder(options, |s: &mut WinState, picked: FileDialogResult, _: &mut Tx| match picked {
            Ok(Some(dir)) => s.open_session(&dir),
            Ok(None) => {}
            Err(e) => s.status.error = format!("the folder dialog could not be shown: {e}"),
        });
    });
    let rule = || parts::menu_rule(ui);
    // The window's own proxy is the window's to start and to stop; one it only follows is not.
    let live = s.proxy().is_some();
    let proxy = if s.can_stop_proxy() {
        menu_item(ui, "Stop proxy", &s.status.address, true).on_press(|s: &mut WinState| s.stop_proxy())
    } else if live {
        menu_item(ui, "Stop proxy", "not this window's: geist stop", false)
    } else if s.can_start_proxy() {
        menu_item(ui, "Start proxy", "", true).on_press(|s: &mut WinState| s.start_proxy())
    } else {
        menu_item(ui, "Start proxy", "geist run", false)
    };
    // The same switch as `geist system-proxy on|off`, and the same saved state.
    let on = s.status.system_proxy;
    let system = if s.system_busy {
        menu_item(ui, "System proxy", "switching…", false)
    } else if s.can_switch_system_proxy() {
        menu_item(ui, if on { "Switch system proxy off" } else { "Switch system proxy on" }, if on { "on" } else { "off" }, true).on_press(|s: &mut WinState| s.switch_system_proxy())
    } else {
        menu_item(ui, "System proxy", if on { "on" } else if live { "off" } else { "off · no proxy runs" }, false)
    };
    let certificate = menu_item(ui, "Certificate…", "", true).on_press(|s: &mut WinState| s.open_certificate());
    let extension = match &s.status.bridge {
        Some(bridge) if bridge.connected => bridge.browser.clone().unwrap_or_else(|| "connected".into()),
        Some(_) => "not connected".into(),
        None => String::new(),
    };
    let extension = menu_item(ui, "Chrome extension…", &extension, true).on_press(|s: &mut WinState| s.open_extension());
    let devices = match &s.status.wireguard {
        Some(wireguard) => format!("on · {}", wireguard.devices),
        None if live => "WireGuard off".to_string(),
        None => String::new(),
    };
    let devices = menu_item(ui, "Devices…", &devices, true).key("menu-devices").on_press(|s: &mut WinState| s.open_devices());
    // DNS spoofing: a list of rules like the bar's, that changes where names lead.
    let dns = match s.rules.count(crate::rules_ui::Kind::Dns) {
        Some((on, _)) if on > 0 => format!("{on} on"),
        _ => String::new(),
    };
    let dns = menu_item(ui, "DNS…", &dns, true).key("menu-dns").on_press(|s: &mut WinState| s.open_dns());
    let browser = menu_item(ui, "Open a browser through the proxy…", if s.browser.started { "running" } else { "HTTP/3" }, true).key("menu-browser").on_press(|s: &mut WinState| s.open_browser());
    // Every port the proxy listens on, and what each is for.
    let listening = crate::listeners_ui::listeners_of(&s.status);
    let listeners = menu_item(ui, "Listeners…", &match listening.len() {
        0 => String::new(),
        n => n.to_string(),
    }, true).key("menu-listeners").on_press(|s: &mut WinState| s.open_listeners());
    // HAR: what the list holds written out, and a file read in as a session of its own.
    let export = menu_item(ui, "Export HAR…", if s.har_busy { "busy" } else { "" }, s.model.len() > 0 && !s.har_busy).key("menu-export-har").on_press(|s: &mut WinState| s.ask_export_har());
    let open_har = menu_item(ui, "Open HAR…", "", !s.har_busy).key("menu-open-har").on_press_tx(|s: &mut WinState, tx: &mut Tx| {
        s.menu = false;
        crate::har_ui::pick_har(tx);
    });
    let reopen = menu_item(ui, "Reopen closed draft", "⇧⌘T", !s.compose.closed.is_empty()).on_press(|s: &mut WinState| {
        s.menu = false;
        if s.compose.reopen_closed() {
            s.screen = Screen::Compose;
        }
    });
    let copy = match api {
        Some(api) => menu_item(ui, "Copy Data API address", &api.clone(), true).on_press_tx(move |s: &mut WinState, tx: &mut Tx| {
            s.menu = false;
            tx.copy(api.clone());
        }),
        None => menu_item(ui, "Copy Data API address", "not running", false),
    };
    // Where things stand in the window: remembered in `layout.json`.
    let below = s.detail_below();
    let placement = menu_item(ui, if below { "Detail pane beside the list" } else { "Detail pane under the list" }, if below { "now under it" } else { "now beside it" }, true)
        .key("menu-detail-placement").on_press(|s: &mut WinState| s.toggle_detail_placement());
    let reset = menu_item(ui, "Reset layout", "dividers and columns", s.layout != crate::layout::Layout::default())
        .key("menu-reset-layout").on_press(|s: &mut WinState| s.reset_layout());
    parts::menu_surface(ui, "menu-list", 330.0)
        .anchored(MENU_KEY, Side::Bottom, Align::End, 4.0)
        .role("menu").label("Menu")
        .modal(true, |s: &mut WinState| s.menu = false)
        .child(open)
        .child(open_har)
        .child(export)
        .child(reopen)
        .child(rule())
        .child(proxy)
        .child(system)
        .child(certificate)
        .child(extension)
        .child(devices)
        .child(dns)
        .child(listeners)
        .child(browser)
        .child(rule())
        .child(placement)
        .child(reset)
        .child(rule())
        .child(copy)
}

/// Where in a URL its path begins: after the scheme and the host.
fn path_start(url: &str) -> usize {
    let host = url.find("://").map_or(0, |at| at + 3);
    url[host..].find(['/', '?', '#']).map_or(url.len(), |at| host + at)
}

/// A URL to read: where it goes in a quiet ink, the path in the ink of what is read first.
/// It wraps at the width of what holds it, as narrow as that is made.
pub fn url_text(ui: &Ui, url: &str) -> El {
    let split = path_start(url);
    let mut shown = text(url.to_string()).set_in(theme::data()).color(ui.text_primary).wrap_anywhere().max_lines(3).selectable(true).shrink().min_w(0.0);
    // An address with no path (a tunnel's host) is all there is to read.
    if split > 0 && split < url.len() {
        shown = shown.spans(vec![Span::new(0, split).color(ui.text_muted)]);
    }
    shown
}

/// The facts of [`summary`], each a chip: how it went in its colour, then how long it
/// took, how much came back and how it travelled.
pub fn summary_chips(ui: &Ui, e: &Entry, stopped: bool) -> El {
    let failed = e.outcome.starts_with("failed");
    let mut chips = row().w_full().gap(6.0).center_y().flex_wrap();
    chips = match e.status {
        _ if e.in_flight && stopped => chips.child(parts::fact(ui, "unfinished: the proxy stopped first", Some(ui.accent_amber))),
        _ if e.in_flight => chips.child(parts::fact(ui, "in flight", Some(ui.accent_purple))),
        Some(status) if !failed => chips.child(parts::fact(ui, status.to_string(), Some(parts::status_ink(ui, status)))),
        Some(status) => chips.child(parts::fact(ui, status.to_string(), Some(ui.accent_red))).child(parts::fact(ui, e.outcome.clone(), Some(ui.accent_red))),
        None => chips.child(parts::fact(ui, e.outcome.clone(), failed.then_some(ui.accent_red))),
    };
    if let Some(ms) = e.took_ms {
        chips = chips.child(parts::fact(ui, duration_label(ms), None));
    }
    if e.res_bytes > 0 {
        chips = chips.child(parts::fact(ui, size_label(e.res_bytes), None));
    }
    if e.proto != "tunnel" && !e.proto.is_empty() {
        chips = chips.child(parts::fact(ui, e.proto_short(), None));
    }
    if !e.identity.is_empty() {
        chips = chips.child(parts::fact(ui, e.identity.clone(), None));
    }
    if e.outcome == "incomplete" {
        chips = chips.child(parts::fact(ui, "incomplete", Some(ui.accent_amber)));
    }
    if e.ws {
        chips = chips.child(parts::fact(ui, "WebSocket", Some(ui.accent_light)));
    }
    chips
}

/// The pane of the selected exchange, a tab of it at a time.
fn detail(s: &WinState, ui: &Rc<Ui>) -> El {
    // A held exchange is shown as what is held, to be changed and let go: its record has
    // nothing of that yet.
    if let Some(edit) = s.shown_hold() {
        return crate::breakpoint_view::pane(s, ui, edit);
    }
    let Some(e) = s.selected.and_then(|seq| s.model.entry(seq)) else {
        return theme::swapped("detail-none", col().grow(1.0).min_w(0.0).h_full()
            .child(parts::empty(ui, &parts::ROWS, "No exchange selected", "Select an exchange in the list to see its request, its response and how it travelled.", None)));
    };
    let seq = e.seq;
    let many = s.also.len() + 1;
    // What can be done with the request: again as it was, or changed. A tunnel has none.
    let mut again = row().gap(6.0).center_y();
    if e.proto != "tunnel" {
        again = again
            .child(parts::icon_text_button(ui, &parts::REPEAT, &if many > 1 { format!("Repeat {many}") } else { "Repeat".to_string() }).key("detail-repeat")
                .help("Send it again, as recorded, and select the new exchange (⌘R)").on_press(|s: &mut WinState| s.repeat_selected()))
            .child(tool_button(ui, "Repeat…", false).key("detail-repeat-more").help("Send it again several times").on_press(|s: &mut WinState| s.ask_repeat()))
            .child(parts::icon_text_button(ui, &parts::EDIT, "Edit in Compose").key("detail-edit").help("Open the request in Compose to change it and send it (⌘E)")
                .on_press(move |s: &mut WinState| s.edit_in_compose(seq)));
    }
    let mut head = col().key("detail-head").w_full().px(PAD).pt(S3).gap(10.0).fill(ui.bg_secondary).border_sides([0.0, 0.0, 1.0, 0.0], ui.border);
    // Its hold ended while its pane was open: said where the pane was.
    if let Some((_, said)) = s.hold_notice().filter(|(of, _)| *of == seq) {
        head = head.child(crate::breakpoint_view::notice(ui, &said));
    }
    let head = head
        .child(row().w_full().gap(10.0).items_start()
            .child(parts::method_tag(ui, &e.method))
            .child(el().grow(1.0).min_w(0.0).pt(1.0).child(url_text(ui, &e.url))))
        // In a narrow pane the buttons go under the facts, not over them.
        .child(row().w_full().gap(10.0).center_y().flex_wrap()
            .child(el().grow(1.0).min_w(180.0).help(summary(e, s.model.stopped())).child(summary_chips(ui, e, s.model.stopped())))
            .child(again))
        .child(detail::tab_bar(ui, &Tab::ALL, s.tab, &e.proto, |s, tab| s.tab = tab));
    // Another exchange is another pane, head and all: nothing of the one before stays.
    theme::swapped(format!("detail-of-{seq}"), col().grow(1.0).min_w(0.0).h_full()
        .child(head)
        .child(detail::tab_body(ui, &s.detail, "detail", s.model.dir(), e.seq, e.conn, s.tab, |s| &mut s.detail)))
}

fn status_line(s: &WinState, ui: &Rc<Ui>) -> El {
    let (shown, total) = s.shown();
    let counts = match (shown, total) {
        (_, 0) => "No exchanges".to_string(),
        (shown, total) if shown == total => format!("{total} exchange{}", if total == 1 { "" } else { "s" }),
        (shown, total) => format!("{shown} of {total} shown"),
    };
    let small = |t: String, ink: Color| text(t).set_in(theme::small()).color(ink);
    let mut line = row().key("status").w_full().h(24.0).px(S3).gap(S4).center_y()
        .fill(ui.bg_secondary).border_sides([1.0, 0.0, 0.0, 0.0], ui.border)
        .child(small(counts, ui.text_muted));
    if s.run_state() == RunState::Stopped {
        line = line.child(small("proxy stopped".into(), ui.accent_amber));
    }
    // Exchanges that wait for somebody: said where it is seen whatever is on show.
    let held = s.held_count();
    if held > 0 {
        line = line.child(small(format!("{held} held"), ui.accent_amber).key("status-held"));
    }
    // What went wrong, else what was done: in whole when pointed at.
    let said = if s.status.error.is_empty() { (&s.status.notice, ui.text_secondary) } else { (&s.status.error, ui.accent_red) };
    if !said.0.is_empty() {
        line = line.child(small(said.0.clone(), said.1).key("status-said").truncate().shrink().min_w(0.0).help(said.0.clone()).selectable(true));
    }
    line = line.child(el().grow(1.0));
    if !s.model.dir().as_os_str().is_empty() {
        // Where the session is, for whoever wants its files: a press copies the path.
        let dir = s.model.dir().to_path_buf();
        let name = dir.file_name().map_or(String::new(), |name| name.to_string_lossy().into_owned());
        line = line.child(el().key("session-dir").h(20.0).px(6.0).center().radius(R_S).hover(theme::ink().alpha(0.06))
            .cursor(Cursor::Pointer).role("button").label("Copy the session's path").help("Copy the session's path")
            .on_press_tx(move |_: &mut WinState, tx: &mut Tx| tx.copy(dir.to_string_lossy().into_owned()))
            .child(small(name, ui.text_muted)));
    }
    // How the session is kept: the limits on old sessions, and its mirror.
    if let Some(auto_save) = &s.status.auto_save {
        line = line.child(small(auto_save.line(), if auto_save.failing() { ui.accent_amber } else { ui.text_muted }).key("status-auto-save").help(auto_save.help()));
    }
    if let Some(mirror) = &s.status.mirror {
        line = line.child(small(mirror.line(), if mirror.ok { ui.text_muted } else { ui.accent_amber }).key("status-mirror").help(mirror.help()));
    }
    if let Some(wireguard) = &s.status.wireguard {
        line = line.child(small(wireguard.line(), ui.text_muted).key("status-wireguard").help(format!("WireGuard listens on {} (UDP)", wireguard.addr)));
    }
    let (system, ink) = match (s.system_busy, s.status.system_proxy) {
        (true, _) => ("System proxy switching…", ui.text_muted),
        (false, true) => ("System proxy on", ui.accent_amber),
        (false, false) => ("System proxy off", ui.text_muted),
    };
    line.child(small(system.into(), ink))
}
