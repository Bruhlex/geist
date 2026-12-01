//! Menu, "Devices…": phones and other devices that join the proxy as WireGuard peers.
//!
//! What the window knows of them is what the proxy says on its control socket, asked on a
//! worker as everything else is: whether WireGuard is on (`status`), the devices and the
//! host their profiles name (`wireguard` `peers`). It adds and removes devices (`add`,
//! `remove`), and switches WireGuard on and off for its own proxy (`on`, `off`) — on only
//! after the person has been told, once in the window's run, what that opens to the
//! network.
//!
//! **A device's profile is its private key.** It is asked for (`profile`) when the page
//! of that device's code is opened, and at no other time; it is held by that page alone
//! and overwritten when the page closes. It is never written to the layout, the session,
//! a log or the status line; the person can copy it, or save the code as a PNG only they
//! can read.

use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rune::TextEdit;
use serde_json::{Value, json};
use geist_core::{control, qr, wg};

use crate::actions::{Done, ask};
use crate::window::{Origin, WinState};

/// Where the window's own proxy listens for devices when WireGuard is switched on from the
/// panel: every interface, on WireGuard's usual port, as `run --wireguard` has it.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:51820";

/// The key of the name field of "Add device", for whoever gives it the focus.
pub const NAME_KEY: &str = "device-name";
/// The key of the host field.
pub const HOST_KEY: &str = "device-host";

/// One device, as the proxy lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    /// Its address in the tunnel, `10.77.0.2`.
    pub address: String,
    /// When its last handshake was (RFC 3339); `None` before the first.
    pub last_handshake: Option<String>,
    /// Bytes of IP packets from it and to it.
    pub rx: u64,
    pub tx: u64,
}

/// What the proxy says of its WireGuard when it is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Devices {
    /// Where the endpoint listens, `0.0.0.0:51820`.
    pub addr: String,
    /// `HOST:PORT`, what a profile names as the endpoint; `None` when the proxy has no
    /// address to offer.
    pub endpoint: Option<String>,
    /// How the host was chosen.
    pub endpoint_chosen: Option<String>,
    pub list: Vec<Device>,
}

impl Devices {
    /// From the answer to `wireguard` `peers`.
    pub fn of(reply: &Value) -> Devices {
        let text = |value: &Value| value.as_str().map(str::to_string);
        Devices {
            addr: text(&reply["addr"]).unwrap_or_default(),
            endpoint: text(&reply["endpoint"]),
            endpoint_chosen: text(&reply["endpoint_chosen"]),
            list: reply["peers"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|peer| Device {
                    name: text(&peer["name"]).unwrap_or_default(),
                    address: text(&peer["address"]).unwrap_or_default(),
                    last_handshake: text(&peer["last_handshake"]),
                    rx: peer["rx"].as_u64().unwrap_or(0),
                    tx: peer["tx"].as_u64().unwrap_or(0),
                })
                .collect(),
        }
    }
}

/// How WireGuard stands, as the proxy last said.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum WgState {
    /// Not asked yet, or there is no proxy to ask.
    #[default]
    Unknown,
    Off,
    On(Devices),
}

/// One device's profile, as the page of its code holds it. **The device's private key.**
/// Overwritten when it is dropped; never printed by `Debug`.
pub struct Profile {
    text: String,
    /// The QR code's modules, quiet zone included: `side` a side, row by row.
    side: usize,
    dark: Vec<bool>,
}

impl Profile {
    /// The profile and the QR code of it.
    pub fn new(text: String) -> Result<Profile, String> {
        let matrix = match qr::Matrix::of(&text) {
            Ok(matrix) => matrix,
            Err(e) => {
                wipe(text);
                return Err(e.to_string());
            }
        };
        let side = matrix.side();
        let dark = (0..side * side).map(|at| matrix.dark(at % side, at / side)).collect();
        Ok(Profile { text, side, dark })
    }

    /// The text the WireGuard app reads.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The code: how many modules a side, and which are dark, row by row.
    pub fn modules(&self) -> (usize, &[bool]) {
        (self.side, &self.dark)
    }

    /// What the profile names as the endpoint, `HOST:PORT`.
    pub fn endpoint(&self) -> Option<&str> {
        self.text.lines().find_map(|line| line.strip_prefix("Endpoint = "))
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        wipe(std::mem::take(&mut self.text));
        self.dark.fill(false);
        std::hint::black_box(&self.dark);
    }
}

impl std::fmt::Debug for Profile {
    /// Without the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile").field("side", &self.side).finish_non_exhaustive()
    }
}

/// Overwrites the bytes of a text before letting go of them.
fn wipe(text: String) {
    let mut bytes = text.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

/// What the panel shows. Each page takes the place of the one before.
pub enum Page {
    /// Whether WireGuard is on, and the devices.
    List,
    /// The name of a new device.
    Add { name: TextEdit, error: String, busy: bool },
    /// One device's code. Its profile is asked for when the page opens and is dropped
    /// with the page.
    Code { name: String, profile: Option<Profile>, error: String },
    /// "Remove iPhone?"
    Remove { name: String, error: String, busy: bool },
    /// What switching WireGuard on opens to the network, said before it is.
    Warn { text: String },
}

/// What the window holds of the devices.
pub struct DevicesUi {
    /// The panel and its page; `None` while it is closed.
    pub page: Option<Page>,
    pub state: WgState,
    /// What went wrong last, for the panel.
    pub error: String,
    /// A reading is under way.
    pub(crate) reading: bool,
    /// Another reading was asked for while one was under way (after a change): what that
    /// one brings may be from before the change, so it is read again when it is in.
    reread: bool,
    /// When the proxy was last asked.
    pub(crate) read_at: f64,
    /// A switch on or off is with the proxy.
    pub switching: bool,
    /// The network warning was confirmed in this run of the window: it is not asked again.
    pub warned: bool,
    /// Where the window's own proxy listens for devices when WireGuard is switched on here.
    pub listen: SocketAddr,
    /// The host the profiles are to name, as typed. Empty: as the proxy chooses it.
    pub host: TextEdit,
    /// What suggests the host when the field is empty: this machine's address on the
    /// network with the default route. `None` (a test, a scene): nothing is suggested.
    pub suggest_host: Option<fn() -> Option<String>>,
    /// "Now", in milliseconds since 1970, for how long ago a handshake was: `None` is the
    /// clock's (a scene sets it).
    pub now: Option<u64>,
    scratch: TextEdit,
}

impl Default for DevicesUi {
    fn default() -> Self {
        DevicesUi {
            page: None,
            state: WgState::Unknown,
            error: String::new(),
            reading: false,
            reread: false,
            read_at: f64::MIN,
            switching: false,
            warned: false,
            listen: DEFAULT_LISTEN.parse().expect("the default address"),
            host: TextEdit::new(""),
            suggest_host: None,
            now: None,
            scratch: TextEdit::new(""),
        }
    }
}

impl DevicesUi {
    /// Forgets what a proxy said: the window follows another one, or none. What was set
    /// in this run (the warning confirmed, the address, the host) stays.
    pub fn forget(&mut self) {
        let kept = DevicesUi {
            warned: self.warned,
            listen: self.listen,
            host: std::mem::replace(&mut self.host, TextEdit::new("")),
            suggest_host: self.suggest_host,
            now: self.now,
            ..DevicesUi::default()
        };
        *self = kept;
    }

    /// Whether any page holds a device's profile now.
    #[cfg(test)]
    pub fn holds_profile(&self) -> bool {
        matches!(&self.page, Some(Page::Code { profile: Some(_), .. }))
    }

    /// The name field of "Add device", or a scratch field when that page is not open.
    pub fn name_edit(&mut self) -> &mut TextEdit {
        match &mut self.page {
            Some(Page::Add { name, .. }) => name,
            _ => &mut self.scratch,
        }
    }

    /// "Now" in milliseconds since 1970.
    pub fn now_ms(&self) -> u64 {
        self.now.unwrap_or_else(crate::breakpoint_ui::now_ms)
    }
}

/// What a worker was asked to do with the proxy's WireGuard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    /// Read how it stands: `status`, then `peers`.
    Read,
    Add(String),
    Remove(String),
    On,
    Off,
}

/// The question "Remove iPhone?" puts.
pub fn remove_question(name: &str) -> String {
    format!("Remove {name}? It is cut off at once.")
}

/// How long ago a handshake was, `2 min ago`; `never` when there was none.
pub fn ago(stamp: Option<&str>, now_ms: u64) -> String {
    let Some(at) = stamp.and_then(crate::breakpoint_ui::epoch_ms) else {
        return if stamp.is_some() { "at an unknown time".to_string() } else { "never".to_string() };
    };
    let seconds = now_ms.saturating_sub(at) / 1000;
    match seconds {
        0..5 => "just now".to_string(),
        5..60 => format!("{seconds} s ago"),
        60..3_600 => format!("{} min ago", seconds / 60),
        3_600..86_400 => format!("{} h ago", seconds / 3_600),
        _ => format!("{} d ago", seconds / 86_400),
    }
}

/// What the proxy refused, without the command's name before it.
fn refused(why: String) -> String {
    why.strip_prefix("wireguard: ").map(str::to_string).unwrap_or(why)
}

/// Reads how WireGuard stands: `status`, and when it is on, `peers`.
fn read(control: &Path) -> Result<Value, String> {
    let status = ask(control, &json!({"cmd": "status"}), Some(control::REQUEST_TIMEOUT))?;
    if !status["wireguard"].is_object() {
        return Ok(Value::Null);
    }
    ask(control, &json!({"cmd": "wireguard", "op": "peers"}), Some(control::REQUEST_TIMEOUT))
}

/// Asks the proxy on `control` for the profile of device `name`. Read here rather than
/// through [`ask`], so that the bytes it came in are overwritten once the text is taken out:
/// the window keeps one copy, the page's.
fn fetch_profile(control: &Path, name: &str) -> Result<String, String> {
    let fail = |e: std::io::Error| e.to_string();
    // Through the core's client: the socket and the process on it must be this user's.
    let mut stream = control::connect(control).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(control::REQUEST_TIMEOUT)).map_err(fail)?;
    stream.set_read_timeout(Some(control::REQUEST_TIMEOUT)).map_err(fail)?;
    stream.write_all(format!("{}\n", json!({"cmd": "wireguard", "op": "profile", "name": name})).as_bytes()).map_err(fail)?;
    let mut line = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    let read = loop {
        match stream.read(&mut chunk) {
            Ok(0) => break Err("the proxy closed the control socket before it answered".to_string()),
            Ok(n) => {
                line.extend_from_slice(&chunk[..n]);
                if let Some(end) = line.iter().position(|byte| *byte == b'\n') {
                    break Ok(end);
                }
                if line.len() > 1 << 20 {
                    break Err("the proxy's answer is longer than any profile".to_string());
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                break Err(format!("the proxy on the control socket {} did not answer within {} s", control.display(), control::REQUEST_TIMEOUT.as_secs()));
            }
            Err(e) => break Err(e.to_string()),
        }
    };
    let answer = read.and_then(|end| serde_json::from_slice::<Value>(&line[..end]).map_err(|e| format!("the proxy's answer is not JSON: {e}")));
    chunk.fill(0);
    line.fill(0);
    std::hint::black_box((&chunk, &line));
    let mut answer = answer?;
    if answer["ok"] != true {
        return Err(answer["error"].as_str().unwrap_or("the proxy refused and gave no reason").to_string());
    }
    match answer["profile"].take() {
        Value::String(profile) => Ok(profile),
        _ => Err("the proxy's answer holds no profile".to_string()),
    }
}

/// Writes `bytes` to `path` so that only this machine's user can read it (mode 0600, also
/// when the file was there before).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()
}

impl WinState {
    /// Menu, Devices…: the panel, with how WireGuard stands read afresh.
    pub fn open_devices(&mut self) {
        self.menu = false;
        self.context = None;
        self.devices.error.clear();
        self.devices.page = Some(Page::List);
        if self.devices.host.text.is_empty()
            && let Some(suggested) = self.devices.suggest_host.and_then(|suggest| suggest())
        {
            self.devices.host = TextEdit::new(&suggested);
        }
        self.read_devices();
    }

    /// Closes the panel, and whatever page of it is open: a profile with it.
    pub fn close_devices(&mut self) {
        self.devices.page = None;
        self.devices.error.clear();
    }

    /// Back to the list from a page of the panel. The page that closes takes what it held.
    pub fn devices_back(&mut self) {
        if self.devices.page.is_some() {
            self.devices.page = Some(Page::List);
        }
    }

    /// Whether the panel can switch WireGuard on and off: the proxy is the window's own and
    /// runs. One the window only follows was started by somebody else, with what they chose.
    pub fn can_switch_wireguard(&self) -> bool {
        self.status.origin == Origin::Own && self.proxy().is_some()
    }

    /// Asks the proxy how its WireGuard stands, on a worker. Nothing is asked while an
    /// answer is on its way, or when there is no proxy: then nothing is known.
    pub fn read_devices(&mut self) {
        let Some((control, _)) = self.proxy() else {
            self.devices.state = WgState::Unknown;
            return;
        };
        if self.devices.reading {
            self.devices.reread = true;
            return;
        }
        self.devices.reading = true;
        let again = control.clone();
        self.jobs.run(move || Done::Wireguard { result: read(&control), asked: Asked::Read, control }, move |why| Done::Wireguard { control: again, asked: Asked::Read, result: Err(why) });
    }

    /// One change to the proxy's WireGuard, on a worker.
    fn change_wireguard(&mut self, asked: Asked, command: Value) {
        let Some((control, _)) = self.proxy() else {
            self.devices.switching = false;
            self.devices_refused("no proxy is running here: devices join a proxy that runs (Menu, Start proxy)".to_string());
            return;
        };
        self.devices.error.clear();
        let (again, asked_again) = (control.clone(), asked.clone());
        self.jobs.run(move || Done::Wireguard { result: ask(&control, &command, Some(control::REQUEST_TIMEOUT)), asked, control }, move |why| Done::Wireguard { control: again, asked: asked_again, result: Err(why) });
    }

    /// Says why a change was not made: on the page that asked for it, else in the panel.
    fn devices_refused(&mut self, why: String) {
        match &mut self.devices.page {
            Some(Page::Add { error, busy, .. } | Page::Remove { error, busy, .. }) => (*error, *busy) = (why, false),
            _ => self.devices.error = why,
        }
    }

    /// "Add device": the page with the name field.
    pub fn ask_add_device(&mut self) {
        self.devices.page = Some(Page::Add { name: TextEdit::new(""), error: String::new(), busy: false });
        self.focus = Some(NAME_KEY);
    }

    /// The page's "Add": the proxy is asked to make the device under the name typed, and
    /// says in its own words when it will not.
    pub fn confirm_add_device(&mut self) {
        let Some(Page::Add { name, busy, error }) = &mut self.devices.page else { return };
        if *busy {
            return;
        }
        let name = name.text.to_string();
        (*busy, *error) = (true, String::new());
        self.change_wireguard(Asked::Add(name.clone()), json!({"cmd": "wireguard", "op": "add", "name": name}));
    }

    /// "Show code": the page of a device's code, and its profile asked for, once.
    pub fn show_device_code(&mut self, name: &str) {
        self.devices.page = Some(Page::Code { name: name.to_string(), profile: None, error: String::new() });
        let Some((control, _)) = self.proxy() else {
            if let Some(Page::Code { error, .. }) = &mut self.devices.page {
                *error = "no proxy is running here to ask for the code".to_string();
            }
            return;
        };
        let name = name.to_string();
        let (again, name_again) = (control.clone(), name.clone());
        self.jobs.run(move || Done::Profile { result: fetch_profile(&control, &name), name, control }, move |why| Done::Profile { control: again, name: name_again, result: Err(why) });
    }

    /// A profile arrived: taken by the page of that device's code when it is still open and
    /// has none, else overwritten and let go of at once.
    pub(crate) fn profile_arrived(&mut self, control: &Path, name: &str, result: Result<String, String>) {
        let current = self.feed.control() == Some(control);
        match (&mut self.devices.page, result) {
            (Some(Page::Code { name: shown, profile: profile @ None, error }), Ok(text)) if shown.as_str() == name && current => match Profile::new(text) {
                Ok(made) => *profile = Some(made),
                Err(why) => *error = why,
            },
            (Some(Page::Code { name: shown, profile: None, error }), Err(why)) if shown.as_str() == name && current => *error = refused(why),
            (_, Ok(text)) => wipe(text),
            (_, Err(_)) => {}
        }
    }

    /// "Remove": asks first.
    pub fn ask_remove_device(&mut self, name: &str) {
        self.devices.page = Some(Page::Remove { name: name.to_string(), error: String::new(), busy: false });
    }

    /// The question's "Remove": the device is removed, and cut off at once.
    pub fn confirm_remove_device(&mut self) {
        let Some(Page::Remove { name, busy, error }) = &mut self.devices.page else { return };
        if *busy {
            return;
        }
        let name = name.clone();
        (*busy, *error) = (true, String::new());
        self.change_wireguard(Asked::Remove(name.clone()), json!({"cmd": "wireguard", "op": "remove", "name": name}));
    }

    /// "Switch on": the host is looked at, the network warning is said when there is one
    /// and was not confirmed yet in this run, and only then the proxy is asked.
    pub fn switch_wireguard_on(&mut self) {
        if !self.can_switch_wireguard() {
            self.devices.error = "This window switches WireGuard of its own proxy only. The proxy it follows was started elsewhere: start it with `geist run --wireguard`.".to_string();
            return;
        }
        let host = self.devices.host.text.trim().to_string();
        if !host.is_empty()
            && let Err(why) = wg::check_endpoint_host(&host)
        {
            self.devices.error = format!("The host devices reach this Mac at: {why}.");
            return;
        }
        match wg::network_warning(self.devices.listen, false) {
            Some(text) if !self.devices.warned => self.devices.page = Some(Page::Warn { text: text.strip_prefix("warning: ").unwrap_or(&text).to_string() }),
            _ => self.send_wireguard_on(),
        }
    }

    /// The warning's "Switch on": confirmed for the rest of this run, and asked.
    pub fn confirm_wireguard_on(&mut self) {
        if !matches!(self.devices.page, Some(Page::Warn { .. })) {
            return;
        }
        self.devices.warned = true;
        self.devices.page = Some(Page::List);
        self.send_wireguard_on();
    }

    fn send_wireguard_on(&mut self) {
        if self.devices.switching {
            return;
        }
        let host = self.devices.host.text.trim().to_string();
        let host = (!host.is_empty()).then_some(host);
        self.devices.switching = true;
        self.change_wireguard(Asked::On, json!({"cmd": "wireguard", "op": "on", "listen": self.devices.listen.to_string(), "host": host}));
    }

    /// "Switch off": every device's connection is reset and the port closed; the devices
    /// stay for the next time.
    pub fn switch_wireguard_off(&mut self) {
        if !self.can_switch_wireguard() {
            self.devices.error = "This window switches WireGuard of its own proxy only.".to_string();
            return;
        }
        if self.devices.switching {
            return;
        }
        self.devices.switching = true;
        self.change_wireguard(Asked::Off, json!({"cmd": "wireguard", "op": "off"}));
    }

    /// What a worker brought back from the proxy on `control`.
    pub(crate) fn wireguard_answered(&mut self, control: &Path, asked: Asked, result: Result<Value, String>) {
        match asked {
            Asked::Read => self.devices.reading = false,
            Asked::On | Asked::Off => self.devices.switching = false,
            Asked::Add(_) | Asked::Remove(_) => {}
        }
        // The answer of a proxy the window has let go of says nothing about this one.
        if self.feed.control() != Some(control) {
            return;
        }
        match (asked, result) {
            (Asked::Read, Ok(reply)) => {
                if std::mem::take(&mut self.devices.reread) {
                    return self.read_devices();
                }
                self.devices.state = if reply.is_object() { WgState::On(Devices::of(&reply)) } else { WgState::Off };
                // Which device has which address now: an address another device had before
                // is not taken for that one in the traffic any more.
                if let WgState::On(devices) = &self.devices.state {
                    let known: Vec<(String, String)> = devices.list.iter().map(|device| (device.name.clone(), device.address.clone())).collect();
                    self.model.devices_known(&known);
                }
                // What the toolbar says is what was just read.
                self.status.wireguard = match &self.devices.state {
                    WgState::On(devices) => Some(crate::window::WgStatus { addr: devices.addr.clone(), devices: devices.list.len() }),
                    _ => None,
                };
                return;
            }
            (Asked::Read, Err(why)) => {
                if std::mem::take(&mut self.devices.reread) {
                    return self.read_devices();
                }
                if self.devices.page.is_some() {
                    self.devices.error = format!("the proxy could not be asked how WireGuard stands: {why}");
                }
                return;
            }
            (Asked::Add(name), Ok(_)) => {
                // The device's page: its code, to be scanned now.
                if matches!(self.devices.page, Some(Page::Add { .. })) {
                    self.show_device_code(&name);
                }
                self.status.notice = format!("Added {name}: scan its code with the WireGuard app on the device.");
            }
            (Asked::Add(_), Err(why)) => self.devices_refused(refused(why)),
            (Asked::Remove(name), Ok(_)) => {
                if matches!(self.devices.page, Some(Page::Remove { .. })) {
                    self.devices.page = Some(Page::List);
                }
                self.status.notice = format!("Removed {name}: it is cut off, and its code no longer joins.");
            }
            (Asked::Remove(_), Err(why)) => self.devices_refused(refused(why)),
            (Asked::On, Ok(reply)) => {
                let at = reply["addr"].as_str().unwrap_or_default();
                self.status.notice = format!("WireGuard is on, on {at} (UDP).");
            }
            (Asked::Off, Ok(_)) => self.status.notice = "WireGuard is off: every device was cut off, and the port is closed.".to_string(),
            (Asked::On | Asked::Off, Err(why)) => self.devices.error = refused(why),
        }
        // What changed is read back, and the toolbar told.
        self.read_devices();
        self.refresh_status_soon();
    }

    /// "Copy profile": the profile of the code that is open, to the clipboard. The status
    /// line says that it was copied, not what.
    pub fn device_profile_text(&self) -> Option<(String, String)> {
        match &self.devices.page {
            Some(Page::Code { name, profile: Some(profile), .. }) => Some((name.clone(), profile.text().to_string())),
            _ => None,
        }
    }

    /// "Save as PNG…": the code that is open, written to `path` as a PNG only this
    /// machine's user can read.
    pub fn save_device_code(&mut self, path: &Path) {
        let Some(Page::Code { name, profile, error }) = &mut self.devices.page else {
            self.status.error = "the code was closed before it was saved: nothing was written".to_string();
            return;
        };
        let Some(profile) = profile else {
            *error = "the code is not there yet: nothing was written".to_string();
            return;
        };
        let written = qr::png(profile.text(), 8).and_then(|png| write_private(path, &png));
        match written {
            Ok(()) => {
                error.clear();
                self.status.error.clear();
                self.status.notice = format!("Saved {name}'s code to {} (only you can read it). It is the device's key: delete it once it is scanned.", path.display());
            }
            Err(e) => *error = format!("{} could not be written: {e}", path.display()),
        }
    }

    /// The name a saved code is offered under.
    pub fn device_code_file_name(name: &str) -> String {
        format!("{}-wireguard.png", name.replace([' ', '.'], "-"))
    }

    /// Where a saved code is offered to go.
    pub fn device_code_folder() -> Option<PathBuf> {
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Desktop")).filter(|dir| dir.is_dir())
    }
}
