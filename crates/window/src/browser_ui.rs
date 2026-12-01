//! "Open a browser through the proxy…" (stage 6, task 6): a browser of its own — Google
//! Chrome, else Chromium — that the proxy starts with a profile that is not the user's,
//! every host it looks up sent to the proxy's port (TCP and QUIC), the proxy's certificate
//! pinned ([`geist_core::browser`]). The window asks the proxy, on a worker, through the
//! control socket as for everything else; the proxy starts the browser and quits it.
//!
//! The sheet: which browser, which mode (real behaviour with a list of hosts that may
//! switch to HTTP/3, or HTTP/3 everywhere), the hosts, the page, what each means, and Launch
//! (or Quit browser while one runs). A browser the window launched is quit when the window
//! quits ([`WinState::quit_launched_browser`]).

use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use rune::{Cursor, El, FileDialogOptions, FileDialogResult, TextEdit, Tx, col, el, row, text, text_input};
use serde_json::{Value, json};
use geist_core::control;

use crate::actions::{Done, ask};
use crate::parts;
use crate::theme::{self, R_M, SetIn, Ui, tool_button};
use crate::window::WinState;

/// The keys of the sheet's fields.
pub const PATH_KEY: &str = "browser-path";
pub const HOSTS_KEY: &str = "browser-hosts";
pub const URL_KEY: &str = "browser-url";

/// How long the proxy is given to quit the browser and what is left of it: its own waits,
/// and a little more.
const QUIT_WITHIN: Duration = Duration::from_secs(10);

/// A browser the proxy runs, as its `browser` `status` says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningBrowser {
    pub pid: u64,
    pub executable: String,
    /// `hosts` or `all`.
    pub mode: String,
    pub hosts: Vec<String>,
}

impl RunningBrowser {
    fn of(said: &Value) -> Option<RunningBrowser> {
        Some(RunningBrowser {
            pid: said["pid"].as_u64()?,
            executable: said["executable"].as_str().unwrap_or_default().to_string(),
            mode: said["mode"].as_str().unwrap_or_default().to_string(),
            hosts: said["hosts"].as_array().into_iter().flatten().filter_map(|host| host.as_str()).map(str::to_string).collect(),
        })
    }

    /// `Google Chrome (pid 4211)`.
    pub fn label(&self) -> String {
        let name = Path::new(&self.executable).file_name().map_or_else(|| self.executable.clone(), |name| name.to_string_lossy().into_owned());
        format!("{name} (pid {})", self.pid)
    }
}

/// The sheet's state.
pub struct BrowserSheet {
    /// The browser's program or app bundle; empty: the proxy's choice.
    pub executable: TextEdit,
    /// HTTP/3 everywhere; else real behaviour, with [`BrowserSheet::hosts`].
    pub all: bool,
    /// The hosts that may switch to HTTP/3: commas, spaces or lines between them.
    pub hosts: TextEdit,
    /// The page to open; empty: `about:blank`.
    pub url: TextEdit,
    pub error: String,
    /// A launch or a quit is under way.
    pub busy: bool,
    /// The proxy has said what a launch would take (or that there is none to ask).
    pub read: bool,
    /// The profile the browser gets, as the proxy says it.
    pub profile: String,
    /// The proxy's port, which the browser is sent to.
    pub port: Option<u64>,
    /// The address and port the browser is sent to, when the proxy says (`at` of its
    /// status: the HTTP port's own loopback address).
    pub at: Option<String>,
    /// What the proxy would take as the browser when none is named.
    pub default_executable: Option<String>,
    pub running: Option<RunningBrowser>,
    /// What the proxy said of the last launch beyond that it happened.
    pub said: Vec<String>,
}

impl Default for BrowserSheet {
    fn default() -> Self {
        BrowserSheet {
            executable: TextEdit::new(""),
            all: false,
            hosts: TextEdit::new(""),
            url: TextEdit::new(""),
            error: String::new(),
            busy: false,
            read: false,
            profile: String::new(),
            port: None,
            at: None,
            default_executable: None,
            running: None,
            said: Vec::new(),
        }
    }
}

/// What the window keeps of the browser: the sheet while it is open, and whether the window
/// launched a browser that it has to quit when it quits.
#[derive(Default)]
pub struct BrowserUi {
    pub sheet: Option<BrowserSheet>,
    /// The browser running was launched from this window.
    pub started: bool,
}

/// What the proxy was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    Status,
    Launch,
    Quit,
}

impl BrowserSheet {
    /// The hosts typed, each checked as the proxy checks it (in lower case, without
    /// repeats).
    pub fn host_list(&self) -> Result<Vec<String>, String> {
        let mut hosts: Vec<String> = Vec::new();
        for given in self.hosts.text.split([',', ' ', '\n', '\t']).filter(|host| !host.is_empty()) {
            let host = geist_core::browser::valid_host(given).ok_or_else(|| format!("{given} is not a host name: letters, digits, dashes and dots, without a port"))?;
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        Ok(hosts)
    }

    /// The `launch` command the sheet asks for.
    pub fn command(&self) -> Result<Value, String> {
        let executable = Some(self.executable.text.trim()).filter(|path| !path.is_empty());
        let url = Some(self.url.text.trim()).filter(|url| !url.is_empty());
        let hosts = if self.all { None } else { Some(self.host_list()?) };
        Ok(json!({"cmd": "browser", "op": "launch", "executable": executable, "h3_hosts": hosts, "h3_all": self.all, "url": url}))
    }

    /// What the proxy said of a launch: the fields nobody has typed into are filled with what
    /// it offers (the last launch's browser and mode, the hosts that offered HTTP/3).
    fn fill(&mut self, status: &Value) {
        let text = |value: &Value| value.as_str().map(str::to_string);
        self.profile = text(&status["profile"]).unwrap_or_default();
        self.port = status["port"].as_u64();
        self.at = text(&status["at"]);
        self.default_executable = text(&status["default_executable"]);
        self.running = RunningBrowser::of(&status["running"]);
        let last = &status["last"];
        if !self.read {
            if let Some(executable) = text(&last["executable"]).or_else(|| self.default_executable.clone()) {
                self.executable = TextEdit::new(&executable);
            }
            self.all = last["mode"] == "all";
            let hosts: Vec<&str> = status["h3_hosts"].as_array().into_iter().flatten().filter_map(|host| host.as_str()).collect();
            self.hosts = TextEdit::new(&hosts.join(", "));
        }
        self.read = true;
    }
}

impl WinState {
    /// Menu, "Open a browser through the proxy…": the sheet, and the proxy asked what a
    /// launch would take.
    pub fn open_browser(&mut self) {
        self.menu = false;
        self.context = None;
        self.browser.sheet = Some(BrowserSheet::default());
        self.read_browser();
    }

    pub fn close_browser_sheet(&mut self) {
        self.browser.sheet = None;
    }

    /// The proxy is asked how its browser stands, on a worker.
    fn read_browser(&mut self) {
        let Some((control, _)) = self.proxy() else {
            if let Some(sheet) = &mut self.browser.sheet {
                sheet.read = true;
                sheet.error = "no proxy is running here: a browser is launched by the proxy (Menu, Start proxy)".to_string();
            }
            return;
        };
        let command = json!({"cmd": "browser", "op": "status"});
        let again = control.clone();
        self.jobs.run(move || Done::Browser { result: ask(&control, &command, Some(control::REQUEST_TIMEOUT)), asked: Asked::Status, control }, move |why| Done::Browser { control: again, asked: Asked::Status, result: Err(why) });
    }

    /// The sheet's Launch: what was chosen, to the proxy.
    pub fn launch_browser(&mut self) {
        let proxy = self.proxy();
        let Some(sheet) = &mut self.browser.sheet else { return };
        if sheet.busy {
            return;
        }
        let command = match sheet.command() {
            Ok(command) => command,
            Err(why) => return sheet.error = why,
        };
        let Some((control, _)) = proxy else {
            sheet.error = "no proxy is running here: a browser is launched by the proxy (Menu, Start proxy)".to_string();
            return;
        };
        (sheet.busy, sheet.error) = (true, String::new());
        // A launch may first end what still runs on the profile: as long as a quit.
        let again = control.clone();
        self.jobs.run(move || Done::Browser { result: ask(&control, &command, Some(QUIT_WITHIN)), asked: Asked::Launch, control }, move |why| Done::Browser { control: again, asked: Asked::Launch, result: Err(why) });
    }

    /// The sheet's Quit browser.
    pub fn quit_browser(&mut self) {
        let proxy = self.proxy();
        let Some(sheet) = &mut self.browser.sheet else { return };
        let Some((control, _)) = proxy else { return };
        if sheet.busy {
            return;
        }
        (sheet.busy, sheet.error) = (true, String::new());
        let command = json!({"cmd": "browser", "op": "quit"});
        let again = control.clone();
        self.jobs.run(move || Done::Browser { result: ask(&control, &command, Some(QUIT_WITHIN)), asked: Asked::Quit, control }, move |why| Done::Browser { control: again, asked: Asked::Quit, result: Err(why) });
    }

    /// What the proxy answered.
    pub(crate) fn browser_answered(&mut self, control: &Path, asked: Asked, result: Result<Value, String>) {
        // An answer of a proxy the window has let go of meanwhile says nothing of this one;
        // the sheet is not left waiting for it.
        if self.proxy().is_none_or(|(now, _)| now != control) {
            if let Some(sheet) = &mut self.browser.sheet {
                (sheet.busy, sheet.read) = (false, true);
                if asked != Asked::Status {
                    sheet.error = "the proxy that was asked is not the one the window follows any more".to_string();
                }
            }
            return;
        }
        match (asked, &result) {
            (Asked::Launch, Ok(reply)) => {
                self.browser.started = true;
                let running = RunningBrowser::of(reply);
                self.status.notice = format!("Browser launched through the proxy: {}", running.as_ref().map_or_else(|| "?".to_string(), RunningBrowser::label));
                self.status.error.clear();
            }
            (Asked::Quit, Ok(reply)) => {
                self.browser.started = false;
                self.status.notice = match reply["quit"]["pid"].as_u64() {
                    Some(pid) => format!("Browser quit (pid {pid})"),
                    None => "No browser of the proxy's was running".to_string(),
                };
            }
            _ => {}
        }
        let Some(sheet) = &mut self.browser.sheet else { return };
        match (asked, result) {
            (Asked::Status, Ok(status)) => sheet.fill(&status),
            (Asked::Launch, Ok(reply)) => {
                sheet.busy = false;
                sheet.running = RunningBrowser::of(&reply);
                sheet.said = reply["notes"].as_array().into_iter().flatten().filter_map(|note| note.as_str()).map(str::to_string).collect();
            }
            (Asked::Quit, Ok(_)) => {
                sheet.busy = false;
                sheet.running = None;
                sheet.said.clear();
            }
            (_, Err(why)) => {
                (sheet.busy, sheet.read, sheet.error) = (false, true, why);
            }
        }
        if asked != Asked::Status {
            self.read_browser();
        }
    }

    /// The window quits: a browser it launched is quit by the proxy, before the proxy goes
    /// (the window's own proxy would quit it as it stops; one the window only follows would
    /// not). Waits `within` at most. What to say of it, when there is something.
    pub(crate) fn quit_launched_browser(&mut self, within: Duration) -> Option<String> {
        if !self.browser.started {
            return None;
        }
        self.browser.started = false;
        let (control, _) = self.proxy()?;
        let (done, answered) = std::sync::mpsc::channel();
        let asked = std::thread::Builder::new().name("geist-quit".into()).spawn(move || {
            let _ = done.send(ask(&control, &json!({"cmd": "browser", "op": "quit"}), Some(within)));
        });
        if asked.is_err() {
            return Some("the browser the window launched was not quit: no thread to ask on".to_string());
        }
        Some(match answered.recv_timeout(within) {
            Ok(Ok(reply)) => match reply["quit"]["pid"].as_u64() {
                Some(pid) => format!("the browser the window launched was quit (pid {pid})"),
                None => "the browser the window launched had gone already".to_string(),
            },
            Ok(Err(why)) => format!("the browser the window launched was not quit: {why}"),
            Err(_) => format!("the browser the window launched was not quit within {} s", within.as_secs_f32()),
        })
    }
}

// ── The sheet ──────────────────────────────────────────────────────────────────────────────

fn small(ui: &Ui, t: impl Into<String>) -> El {
    text(t.into()).set_in(theme::small()).color(ui.text_muted).wrap()
}

fn heading(ui: &Ui, t: &str) -> El {
    text(t.to_string()).set_in(theme::heading()).color(ui.text_primary)
}

/// Where a field's text lives in the window's state.
type FieldLens = fn(&mut WinState) -> &mut TextEdit;

/// A one-line field in its box. A field that does not apply is faint and takes no key.
fn field(ui: &Ui, edit: &TextEdit, key: &'static str, label: &str, placeholder: &str, lens: FieldLens, enabled: bool) -> El {
    let input = text_input(edit, theme::data()).single_line().key(key).cursor(Cursor::Text).color(if enabled { theme::ink() } else { ui.text_faint })
        .label(label.to_string()).grow(1.0).min_w(0.0).h(18.0).placeholder(placeholder.to_string(), ui.text_faint)
        .on_edit(lens);
    let boxed = parts::field_box(ui, input).w_full().h(30.0);
    if enabled { boxed } else { boxed.opacity(0.5).disabled(true) }
}

/// The text of a field of the open sheet; a sheet that has gone meanwhile has a spare.
fn sheet_field(s: &mut WinState, of: fn(&mut BrowserSheet) -> &mut TextEdit) -> &mut TextEdit {
    of(s.browser.sheet.get_or_insert_with(BrowserSheet::default))
}

/// One choice of the mode switch.
fn mode(ui: &Ui, label: &str, all: bool, chosen: bool) -> El {
    parts::segment(ui, label, chosen).key(format!("browser-mode-{all}")).on_press(move |s: &mut WinState| {
        if let Some(sheet) = &mut s.browser.sheet {
            sheet.all = all;
        }
    })
}

/// The sheet over the dimmed window.
pub fn panel(s: &WinState, ui: &Rc<Ui>, sheet: &BrowserSheet) -> El {
    let mut body = col().w_full().gap(16.0);
    let busy = sheet.busy;

    // What runs now.
    if let Some(running) = &sheet.running {
        let mode = if running.mode == "all" { "HTTP/3 everywhere".to_string() } else { format!("real behaviour, {} host{} may use HTTP/3", running.hosts.len(), if running.hosts.len() == 1 { "" } else { "s" }) };
        body = body.child(parts::banner(ui.accent_green).key("browser-running")
            .child(el().size(7.0, 7.0).radius(3.5).fill(ui.accent_green))
            .child(text(format!("Running: {} · {mode}", running.label())).set_in(theme::label()).color(ui.text_primary).wrap().grow(1.0).min_w(0.0))
            .child(parts::danger(ui, if busy { "Quitting…" } else { "Quit browser" }).key("browser-quit").h(theme::CONTROL_H).px(10.0)
                .on_press(|s: &mut WinState| s.quit_browser())));
    }

    // The browser.
    let chosen = sheet.executable.text.trim();
    let google = geist_core::browser::is_google_chrome(Path::new(chosen)) || (chosen.is_empty() && sheet.default_executable.as_deref().is_some_and(|path| geist_core::browser::is_google_chrome(Path::new(path))));
    let choose = tool_button(ui, "Choose…", false).key("browser-choose").h(30.0).on_press_tx(|_: &mut WinState, tx: &mut Tx| {
        let options = FileDialogOptions { title: "The browser to launch (an app, or its program)".into(), directory: Some("/Applications".into()), ..FileDialogOptions::default() };
        tx.open_file(options, |s: &mut WinState, picked: FileDialogResult, _: &mut Tx| match picked {
            Ok(Some(path)) => {
                if let Some(sheet) = &mut s.browser.sheet {
                    sheet.executable = TextEdit::new(path.to_string_lossy().into_owned());
                }
            }
            Ok(None) => {}
            Err(e) => s.status.error = format!("the file dialog could not be shown: {e}"),
        });
    });
    let placeholder = sheet.default_executable.clone().unwrap_or_else(|| "/Applications/Google Chrome.app".to_string());
    let mut browser = col().w_full().gap(6.0)
        .child(heading(ui, "Browser"))
        .child(row().w_full().gap(8.0).center_y()
            .child(el().grow(1.0).min_w(0.0).help("Google Chrome when it is installed, else Chromium")
                .child(field(ui, &sheet.executable, PATH_KEY, "The browser's program or app", &placeholder, |s| sheet_field(s, |sheet| &mut sheet.executable), true)))
            .child(choose));
    if google {
        browser = browser.child(small(ui, format!("{}.", geist_core::browser::UPDATER_NOTE)).color(ui.accent_amber));
    }
    // What a person chooses scrolls in a window too short for all of it; what runs, what
    // went wrong and the buttons stay in sight.
    let mut fields = col().w_full().gap(16.0).child(browser);

    // HTTP/3.
    let all = sheet.all;
    fields = fields.child(col().w_full().gap(8.0)
        .child(heading(ui, "HTTP/3"))
        .child(row().child(parts::track(ui).key("browser-mode")
            .child(mode(ui, "Real behaviour", false, !all))
            .child(mode(ui, "HTTP/3 everywhere", true, all))))
        .child(small(ui, if all {
            "Every https site over QUIC from its first request. Chrome's own choice is overridden: HTTP/3 even where a site speaks only HTTP/2, and no fallback to TCP when QUIC fails."
        } else {
            "As Chrome does without the proxy: TCP first, and HTTP/3 where the site offers it (Alt-Svc) — for the hosts below. Every other host stays on TCP."
        }))
        .child(field(ui, &sheet.hosts, HOSTS_KEY, "Hosts that may use HTTP/3", "video.example.com, www.example.org", |s| sheet_field(s, |sheet| &mut sheet.hosts), !all))
        .child(small(ui, "Filled with the hosts whose responses offered HTTP/3 through this proxy, and those of the last launch. A change takes a new launch: quit the browser and launch it again.")));

    // The page.
    fields = fields.child(col().w_full().gap(6.0)
        .child(heading(ui, "Page"))
        .child(field(ui, &sheet.url, URL_KEY, "The page to open", "about:blank", |s| sheet_field(s, |sheet| &mut sheet.url), true)));

    // How it is done, and what to know.
    let port = sheet.at.clone().or_else(|| sheet.port.map(|port| format!("127.0.0.1:{port}"))).unwrap_or_else(|| "the proxy's port".to_string());
    let profile = if sheet.profile.is_empty() { "browser-profile in the proxy's configuration directory".to_string() } else { sheet.profile.clone() };
    fields = fields.child(col().w_full().gap(4.0).px(12.0).py(10.0).radius(R_M).fill(theme::ink().alpha(0.035)).border(1.0, ui.border_subtle.alpha(0.7))
        .child(small(ui, format!("Every host it looks up goes to {port}, TCP and QUIC alike (localhost excepted). The proxy's certificate is pinned for it alone: nothing is installed.")))
        .child(small(ui, format!("Its profile, {profile}, is its own (never yours), kept between launches and cleartext: with the mock keychain its cookies and passwords are protected by nothing but the folder's permissions.")))
        .child(small(ui, "Quit it here, with `geist browser quit`, or by stopping the proxy. Quitting this window quits a browser it launched.")));
    for note in &sheet.said {
        fields = fields.child(small(ui, note.clone()).color(ui.text_secondary));
    }
    // The room the window leaves under the sheet's title, its banners and its buttons.
    let room = s.sizes.panes[1];
    body = body.child(if room > 0.0 { theme::scroll(ui, fields).w_full().max_h((room - 120.0).max(200.0)) } else { fields });
    if !sheet.error.is_empty() {
        body = body.child(parts::banner(ui.accent_red).key("browser-error")
            .child(text(sheet.error.clone()).set_in(theme::label()).color(ui.accent_red).wrap().grow(1.0).min_w(0.0).selectable(true)));
    }
    let live = s.proxy().is_some();
    let launch = match (&sheet.running, busy, sheet.read && live) {
        (Some(_), _, _) => parts::primary(ui, "Launch", "").opacity(0.5).disabled(true).help("One browser at a time: quit this one to launch again"),
        (None, true, _) => parts::primary(ui, "Launching…", "").opacity(0.6).disabled(true),
        (None, false, false) => parts::primary(ui, "Launch", "").opacity(0.5).disabled(true),
        (None, false, true) => parts::primary(ui, "Launch", "").on_press(|s: &mut WinState| s.launch_browser()),
    };
    body = body.child(parts::sheet_foot()
        .child(tool_button(ui, "Done", false).key("browser-done").h(30.0).px(14.0).on_press(|s: &mut WinState| s.close_browser_sheet()))
        .child(launch.key("browser-launch")));
    let sheet = parts::sheet(ui, "browser-sheet", 620.0, "Open a browser through the proxy",
        "A browser of its own, sent to this proxy for every host: its HTTP/1, HTTP/2 and HTTP/3 are recorded like any other client's.")
        .modal(true, |s: &mut WinState| s.close_browser_sheet())
        .child(body);
    parts::backdrop(ui, "browser-backdrop", sheet)
}
