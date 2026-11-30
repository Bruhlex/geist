//! The system proxy: pointing this machine's network services at the proxy and putting
//! back what was there, on macOS through `networksetup`.
//!
//! What was there is written to `<config dir>/system-proxy.json` before the first setting is
//! changed, and that file is the only source for putting it back: a proxy that is killed
//! between two settings, or after all of them, leaves a file from which [`off`] undoes
//! whatever had been done. The commands go through a [`Runner`], as in [`crate::trust`]:
//! the tests see what would be run and run nothing.
//!
//! The commands, as `man networksetup` has them and as they were read on macOS 27:
//!
//! - `-listallnetworkservices`: a line of explanation, then one service per line, a `*` in
//!   front of one that is switched off.
//! - `-getwebproxy S`, `-getsecurewebproxy S`, `-getsocksfirewallproxy S`:
//!   `Enabled: Yes|No`, `Server: host` (blank when none), `Port: N`,
//!   `Authenticated Proxy Enabled: 0|1`.
//! - `-getproxybypassdomains S`: one per line, or one sentence when there are none.
//! - `-setwebproxy S host port` (also `-setsecurewebproxy`, `-setsocksfirewallproxy`):
//!   sets and switches on. `-setwebproxystate S on|off` (and the other two).
//! - `-setproxybypassdomains S d1 d2 …`, `Empty` for none.
//!
//! What this cannot put back: the user name and password of a proxy that asked for them
//! (the system does not hand them out; see [`Saved::authenticated`]), and the address in
//! the field of a setting that had none (it is switched off again, which is what counts).
//! Automatic proxy configuration (a PAC URL, auto-discovery) is not touched.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::trust::{Command, Runner};

/// The saved state's file in the config directory.
pub const STATE_FILE: &str = "system-proxy.json";

/// What is on the bypass list while the system points at the proxy, beside what was there:
/// this machine's own ports (the control socket's neighbours, the Data API) are not sent
/// through the proxy to come back to it.
pub const BYPASS: [&str; 4] = ["localhost", "127.0.0.1", "::1", "*.local"];

const PROGRAM: &str = "networksetup";

/// One proxy setting of a network service, as `networksetup -get…proxy` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySetting {
    pub enabled: bool,
    /// Empty when none is set.
    pub server: String,
    pub port: u16,
    /// The proxy asked for a user name and password. They are not saved (the system keeps
    /// them to itself) and so cannot be put back.
    #[serde(default)]
    pub authenticated: bool,
}

/// One network service as it was before the system was pointed at the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceState {
    pub name: String,
    pub web: ProxySetting,
    pub secure: ProxySetting,
    pub socks: ProxySetting,
    pub bypass: Vec<String>,
}

/// `<config dir>/system-proxy.json`: what the system had, and which proxy it now points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    pub version: u32,
    /// Where the web and secure web proxy settings point now.
    pub http: SocketAddr,
    /// Where the SOCKS setting points now, when it was pointed anywhere.
    pub socks: Option<SocketAddr>,
    /// Whether the SOCKS settings were changed at all, by this or an earlier [`on`]: only
    /// then are they put back.
    #[serde(default)]
    pub socks_changed: bool,
    /// The services that were switched on when the state was saved.
    pub services: Vec<ServiceState>,
}

impl Saved {
    /// The services (and which setting of each) whose proxy had a user name and password,
    /// among the settings that were changed: [`off`] puts the address back, and cannot put
    /// back the password.
    pub fn authenticated(&self) -> Vec<String> {
        let mut found = Vec::new();
        for service in &self.services {
            let kinds = [("web", &service.web, true), ("secure web", &service.secure, true), ("SOCKS", &service.socks, self.socks_changed)];
            for (kind, setting, changed) in kinds {
                if changed && setting.authenticated {
                    found.push(format!("{} ({kind} proxy {}:{})", service.name, setting.server, setting.port));
                }
            }
        }
        found
    }
}

fn state_path(config_dir: &Path) -> PathBuf {
    config_dir.join(STATE_FILE)
}

/// The saved state, when there is one that can be read. `None` when the system was not
/// pointed at a proxy from this config directory (or the file is not what [`on`] wrote:
/// [`on`] and [`off`] say so, and leave it).
pub fn status(config_dir: &Path) -> Option<Saved> {
    read(&state_path(config_dir)).ok().flatten()
}

/// Whether the system was pointed at the proxy that listens on `http`, as far as the saved
/// state says. A proxy on every interface is reached by the system on a loopback address.
pub fn points_at(config_dir: &Path, http: SocketAddr) -> bool {
    status(config_dir).is_some_and(|saved| {
        saved.http.port() == http.port() && (saved.http.ip() == http.ip() || (http.ip().is_unspecified() && saved.http.ip().is_loopback()))
    })
}

fn read(path: &Path) -> io::Result<Option<Saved>> {
    let text = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        text => text.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?,
    };
    match serde_json::from_str::<Saved>(&text) {
        Ok(saved) => Ok(Some(saved)),
        Err(e) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} is not a saved system proxy state ({e}). It is left as it is: it may be all that is known of what the \
                 system had. Look at it, set the proxies in System Settings by hand if need be, then remove it",
                path.display()
            ),
        )),
    }
}

/// Written beside its place and moved there: the file is whole or not there.
fn write(path: &Path, saved: &Saved) -> io::Result<()> {
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    if let Some(dir) = path.parent().filter(|dir| !dir.is_dir()) {
        DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(named)?;
    }
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let text = serde_json::to_string_pretty(saved).map_err(crate::session::json_error)?;
    let written = (|| {
        let _ = std::fs::remove_file(&tmp);
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(named)
}

fn networksetup(args: &[&str]) -> Command {
    Command { program: PROGRAM.to_string(), args: args.iter().map(|arg| arg.to_string()).collect() }
}

/// Runs a command that changes a setting.
fn set(args: &[&str], runner: &mut dyn Runner) -> io::Result<()> {
    let cmd = networksetup(args);
    match runner.run(&cmd.program, &cmd.args)? {
        0 => Ok(()),
        code => Err(io::Error::other(format!("`{cmd}` failed with exit code {code}"))),
    }
}

/// Runs a command that only reports.
fn get(args: &[&str], runner: &mut dyn Runner) -> io::Result<String> {
    let cmd = networksetup(args);
    match runner.output(&cmd.program, &cmd.args)? {
        (0, text) => Ok(text),
        (code, text) => Err(io::Error::other(format!("`{cmd}` failed with exit code {code}: {}", text.trim()))),
    }
}

/// The services that are switched on, from `-listallnetworkservices`.
fn parse_services(text: &str) -> Vec<String> {
    text.lines()
        .enumerate()
        // The first line explains the asterisk.
        .filter(|(i, line)| !(*i == 0 && line.starts_with("An asterisk")))
        .map(|(_, line)| line.trim_end())
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(str::to_string)
        .collect()
}

/// One setting, from `-getwebproxy` and its two siblings.
fn parse_setting(text: &str) -> io::Result<ProxySetting> {
    let field = |name: &str| {
        text.lines().find_map(|line| line.split_once(':').filter(|(key, _)| key.trim() == name).map(|(_, value)| value.trim().to_string()))
    };
    let bad = || io::Error::new(io::ErrorKind::InvalidData, format!("networksetup printed something that is not a proxy setting: {:?}", text.trim()));
    let enabled = match field("Enabled").as_deref() {
        Some("Yes") => true,
        Some("No") => false,
        _ => return Err(bad()),
    };
    let server = field("Server").ok_or_else(bad)?;
    let port = match field("Port").as_deref() {
        Some("") | None => 0,
        Some(port) => port.parse().map_err(|_| bad())?,
    };
    Ok(ProxySetting { enabled, server, port, authenticated: field("Authenticated Proxy Enabled").as_deref() == Some("1") })
}

/// The bypass list, from `-getproxybypassdomains`: one entry per line. With none there is
/// one sentence instead, which no entry can be taken for: an entry has no blank in it.
fn parse_bypass(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    if lines.iter().any(|line| line.contains(char::is_whitespace)) {
        return Vec::new();
    }
    lines.into_iter().map(str::to_string).collect()
}

fn read_services(runner: &mut dyn Runner) -> io::Result<Vec<ServiceState>> {
    let names = parse_services(&get(&["-listallnetworkservices"], runner)?);
    let mut services = Vec::new();
    for name in names {
        services.push(ServiceState {
            web: parse_setting(&get(&["-getwebproxy", &name], runner)?)?,
            secure: parse_setting(&get(&["-getsecurewebproxy", &name], runner)?)?,
            socks: parse_setting(&get(&["-getsocksfirewallproxy", &name], runner)?)?,
            bypass: parse_bypass(&get(&["-getproxybypassdomains", &name], runner)?),
            name,
        });
    }
    Ok(services)
}

/// The three settings and the commands that go with each: set, switch.
const KINDS: [(&str, &str); 3] =
    [("-setwebproxy", "-setwebproxystate"), ("-setsecurewebproxy", "-setsecurewebproxystate"), ("-setsocksfirewallproxy", "-setsocksfirewallproxystate")];

/// Points one service at the proxy.
fn apply(service: &ServiceState, saved: &Saved, runner: &mut dyn Runner) -> io::Result<()> {
    let name = service.name.as_str();
    let (host, port) = (saved.http.ip().to_string(), saved.http.port().to_string());
    set(&[KINDS[0].0, name, &host, &port], runner)?;
    set(&[KINDS[1].0, name, &host, &port], runner)?;
    if let Some(socks) = saved.socks {
        set(&[KINDS[2].0, name, &socks.ip().to_string(), &socks.port().to_string()], runner)?;
    }
    let mut bypass: Vec<&str> = service.bypass.iter().map(String::as_str).collect();
    for ensured in BYPASS {
        if !bypass.iter().any(|entry| entry.eq_ignore_ascii_case(ensured)) {
            bypass.push(ensured);
        }
    }
    set(&[&["-setproxybypassdomains", name], &bypass[..]].concat(), runner)
}

/// Puts one service back as it was saved. Every command is tried; the first failure is
/// what comes back.
fn restore(service: &ServiceState, saved: &Saved, runner: &mut dyn Runner) -> io::Result<()> {
    let name = service.name.as_str();
    let mut first: Option<io::Error> = None;
    let mut keep = |result: io::Result<()>| {
        if let Err(e) = result {
            first.get_or_insert(e);
        }
    };
    let settings = [(&service.web, true), (&service.secure, true), (&service.socks, saved.socks_changed)];
    for ((setting, changed), (set_cmd, state_cmd)) in settings.into_iter().zip(KINDS) {
        if !changed {
            continue;
        }
        // Setting an address switches the proxy on; one that was off is switched off after.
        // Where there was no address, off is all there is to put back.
        if !setting.server.is_empty() {
            keep(set(&[set_cmd, name, &setting.server, &setting.port.to_string()], runner));
        }
        if !setting.enabled || setting.server.is_empty() {
            keep(set(&[state_cmd, name, "off"], runner));
        }
    }
    let bypass: Vec<&str> = if service.bypass.is_empty() { vec!["Empty"] } else { service.bypass.iter().map(String::as_str).collect() };
    keep(set(&[&["-setproxybypassdomains", name], &bypass[..]].concat(), runner));
    first.map_or(Ok(()), Err)
}

fn restore_all(services: &[ServiceState], saved: &Saved, runner: &mut dyn Runner) -> io::Result<()> {
    let mut first = None;
    for service in services {
        if let Err(e) = restore(service, saved, runner) {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

/// An address the system can be told to connect to.
fn check_target(what: &str, addr: SocketAddr) -> io::Result<()> {
    if addr.ip().is_unspecified() || addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{what} {addr} is not an address a client can connect to: name the address the proxy is reached at, e.g. 127.0.0.1 and its port"),
        ));
    }
    Ok(())
}

/// Points every network service that is switched on at the proxy: its web and secure web
/// proxy at `http`, its SOCKS proxy at `socks` when there is one, with [`BYPASS`] added to
/// its bypass list.
///
/// What the services had is saved first, in `config_dir`, and a saved state that is
/// already there is never overwritten: the system then points at a proxy already, and what
/// it has now is not what to put back. When a setting cannot be changed, what was changed
/// until then is put back and the error says so.
pub fn on(config_dir: &Path, http: SocketAddr, socks: Option<SocketAddr>, runner: &mut dyn Runner) -> io::Result<()> {
    if !cfg!(target_os = "macos") {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "setting the system proxy is unsupported on this platform"));
    }
    check_target("the HTTP proxy address", http)?;
    if let Some(socks) = socks {
        check_target("the SOCKS proxy address", socks)?;
    }
    let path = state_path(config_dir);
    let saved = match read(&path)? {
        Some(before) => Saved { http, socks, socks_changed: before.socks_changed || socks.is_some(), ..before },
        None => Saved { version: 1, http, socks, socks_changed: socks.is_some(), services: read_services(runner)? },
    };
    if saved.services.is_empty() {
        return Err(io::Error::other("no network service is switched on: there is nothing to point at the proxy"));
    }
    write(&path, &saved)?;
    for (done, service) in saved.services.iter().enumerate() {
        let Err(e) = apply(service, &saved, runner) else { continue };
        // This service may be half changed: it is put back with the ones before it.
        return Err(match restore_all(&saved.services[..=done], &saved, runner) {
            Ok(()) => {
                let _ = std::fs::remove_file(&path);
                io::Error::new(e.kind(), format!("{e}; the settings changed until then were put back as they were"))
            }
            Err(again) => io::Error::new(
                e.kind(),
                format!(
                    "{e}; and putting back what was changed until then failed as well ({again}). What the system had is kept \
                     in {}: `geist system-proxy off` tries again",
                    path.display()
                ),
            ),
        });
    }
    Ok(())
}

/// Puts back what [`on`] saved and removes the saved state. `false`, and no command at all,
/// when there is none. The system is not asked what it has now: the file says what to set.
///
/// When a setting cannot be put back the others still are, the error says which, and the
/// saved state is kept for another try.
pub fn off(config_dir: &Path, runner: &mut dyn Runner) -> io::Result<bool> {
    let path = state_path(config_dir);
    let Some(saved) = read(&path)? else { return Ok(false) };
    if !cfg!(target_os = "macos") {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "setting the system proxy is unsupported on this platform"));
    }
    if let Err(e) = restore_all(&saved.services, &saved, runner) {
        return Err(io::Error::new(
            e.kind(),
            format!(
                "{e}. What could be put back was; what the system had is kept in {} for another try (when a service in it is \
                 gone for good, set the rest by hand in System Settings and remove the file)",
                path.display()
            ),
        ));
    }
    std::fs::remove_file(&path).map_err(|e| io::Error::new(e.kind(), format!("the settings were put back, but {} could not be removed: {e}", path.display())))?;
    Ok(true)
}

/// What [`off_or_earlier`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutBack {
    /// No state was saved, in either directory: nothing was run.
    Nothing,
    /// What was saved in the configuration directory was put back, as [`off`] does.
    Saved,
    /// What the earlier name saved, in this file, was put back. The file is left as it is.
    Earlier(PathBuf),
    /// The earlier name saved this file, and the system no longer points at the proxy it
    /// names: nothing was put back.
    EarlierNoLonger(PathBuf),
}

/// [`off`], and when `config_dir` has no saved state, the one the proxy saved under its
/// earlier name in `earlier` (see [`crate::migrate`]): a machine it left pointing at itself
/// can still be put back.
///
/// That directory is only read, never written: it is the earlier version's, which may still
/// be in use. Since its file is not removed after, it is put back only while the system
/// still points at the proxy it names (that much is asked of the system); otherwise settings
/// made since would be replaced with old ones, every time.
pub fn off_or_earlier(config_dir: &Path, earlier: Option<&Path>, runner: &mut dyn Runner) -> io::Result<PutBack> {
    if off(config_dir, runner)? {
        return Ok(PutBack::Saved);
    }
    let Some(earlier) = earlier else { return Ok(PutBack::Nothing) };
    let path = state_path(earlier);
    let Some(saved) = read(&path)? else { return Ok(PutBack::Nothing) };
    if !cfg!(target_os = "macos") {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "setting the system proxy is unsupported on this platform"));
    }
    if !still_points_at(&saved, runner)? {
        return Ok(PutBack::EarlierNoLonger(path));
    }
    if let Err(e) = restore_all(&saved.services, &saved, runner) {
        return Err(io::Error::new(
            e.kind(),
            format!("{e}. What could be put back was; what the system had is in {} (saved under the earlier name)", path.display()),
        ));
    }
    Ok(PutBack::Earlier(path))
}

/// Whether a service of `saved` that is still there has its web or secure web proxy
/// switched on at the address `saved` names, as the system has it now.
fn still_points_at(saved: &Saved, runner: &mut dyn Runner) -> io::Result<bool> {
    let there = parse_services(&get(&["-listallnetworkservices"], runner)?);
    for service in saved.services.iter().filter(|service| there.contains(&service.name)) {
        for ask in ["-getwebproxy", "-getsecurewebproxy"] {
            let now = parse_setting(&get(&[ask, &service.name], runner)?)?;
            let at = now.server == saved.http.ip().to_string() || now.server.parse::<std::net::IpAddr>().is_ok_and(|ip| ip == saved.http.ip());
            if now.enabled && at && now.port == saved.http.port() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// A `networksetup` that exists only here: it answers the `-list…` and `-get…` commands
    /// from a table the way the real one prints them, applies the `-set…` commands to that
    /// table, and keeps what it was asked. Nothing is run.
    struct Fake {
        /// As listed: a name with `*` in front is a service that is switched off.
        listed: Vec<String>,
        services: Vec<ServiceState>,
        reads: Vec<Vec<String>>,
        sets: Vec<Vec<String>>,
        /// The set command with this index (from 0) and every later one exits with 1.
        fail_from: Option<usize>,
        /// Where the saved state belongs, and whether it was there at the first set.
        state_file: PathBuf,
        saved_before_first_set: Option<bool>,
    }

    fn setting(enabled: bool, server: &str, port: u16) -> ProxySetting {
        ProxySetting { enabled, server: server.to_string(), port, authenticated: false }
    }

    fn off_setting() -> ProxySetting {
        setting(false, "", 0)
    }

    /// Wi-Fi with a company proxy for the web and a bypass list; Ethernet with nothing.
    fn two_services() -> Vec<ServiceState> {
        vec![
            ServiceState {
                name: "Wi-Fi".to_string(),
                web: setting(true, "proxy.corp.test", 3128),
                secure: setting(false, "proxy.corp.test", 3129),
                socks: off_setting(),
                bypass: vec!["*.local".to_string(), "169.254/16".to_string()],
            },
            ServiceState { name: "USB 10/100 LAN".to_string(), web: off_setting(), secure: off_setting(), socks: off_setting(), bypass: vec![] },
        ]
    }

    impl Fake {
        fn new(dir: &Path, services: Vec<ServiceState>) -> Fake {
            Fake {
                listed: services.iter().map(|s| s.name.clone()).collect(),
                services,
                reads: vec![],
                sets: vec![],
                fail_from: None,
                state_file: dir.join(STATE_FILE),
                saved_before_first_set: None,
            }
        }

        fn service(&mut self, name: &str) -> Option<&mut ServiceState> {
            self.services.iter_mut().find(|s| s.name == name)
        }

        fn print(setting: &ProxySetting) -> String {
            format!(
                "Enabled: {}\nServer: {}\nPort: {}\nAuthenticated Proxy Enabled: {}\n",
                if setting.enabled { "Yes" } else { "No" },
                setting.server,
                setting.port,
                setting.authenticated as u8
            )
        }
    }

    fn pick<'a>(service: &'a mut ServiceState, what: &str) -> &'a mut ProxySetting {
        if what.contains("secureweb") {
            &mut service.secure
        } else if what.contains("socks") {
            &mut service.socks
        } else {
            &mut service.web
        }
    }

    impl Runner for Fake {
        fn output(&mut self, program: &str, args: &[String]) -> io::Result<(i32, String)> {
            assert_eq!(program, "networksetup");
            self.reads.push(args.to_vec());
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            if args == ["-listallnetworkservices"] {
                return Ok((0, format!("An asterisk (*) denotes that a network service is disabled.\n{}\n", self.listed.join("\n"))));
            }
            let [what, name] = args[..] else { panic!("not a command that only reads: {args:?}") };
            let Some(service) = self.service(name) else {
                return Ok((8, "** Error: Unable to find item in network database.\n".to_string()));
            };
            Ok((0, match what {
                "-getwebproxy" => Fake::print(&service.web),
                "-getsecurewebproxy" => Fake::print(&service.secure),
                "-getsocksfirewallproxy" => Fake::print(&service.socks),
                "-getproxybypassdomains" if service.bypass.is_empty() => format!("There aren't any bypass domains set on {name}.\n"),
                "-getproxybypassdomains" => service.bypass.join("\n") + "\n",
                _ => panic!("not a command that only reads: {args:?}"),
            }))
        }

        fn run(&mut self, program: &str, args: &[String]) -> io::Result<i32> {
            assert_eq!(program, "networksetup");
            if self.saved_before_first_set.is_none() {
                self.saved_before_first_set = Some(self.state_file.is_file());
            }
            self.sets.push(args.to_vec());
            if self.fail_from.is_some_and(|from| self.sets.len() > from) {
                return Ok(1);
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let name = args[1];
            let service = self.service(name).unwrap_or_else(|| panic!("no service {name:?}"));
            match args[0] {
                "-setwebproxy" | "-setsecurewebproxy" | "-setsocksfirewallproxy" => {
                    assert_eq!(args.len(), 4, "{args:?}");
                    let setting = pick(service, args[0]);
                    // As the manual has it: "Turns proxy on."
                    *setting = ProxySetting { enabled: true, server: args[2].to_string(), port: args[3].parse().unwrap(), authenticated: false };
                }
                "-setwebproxystate" | "-setsecurewebproxystate" | "-setsocksfirewallproxystate" => {
                    assert_eq!(args.len(), 3, "{args:?}");
                    let setting = pick(service, args[0]);
                    setting.enabled = match args[2] {
                        "on" => true,
                        "off" => false,
                        other => panic!("state {other:?}"),
                    };
                }
                "-setproxybypassdomains" => {
                    assert!(args.len() >= 3, "{args:?}");
                    service.bypass = if args[2..] == ["Empty"] { vec![] } else { args[2..].iter().map(|d| d.to_string()).collect() };
                }
                other => panic!("the fake does not know {other}"),
            }
            Ok(0)
        }
    }

    /// Every service is as it was: each setting that had an address has it again, on or off
    /// as it was; one that had none is off; the bypass list is the one that was there.
    fn assert_as_before(now: &[ServiceState], before: &[ServiceState]) {
        assert_eq!(now.len(), before.len());
        for (now, before) in now.iter().zip(before) {
            for (now, before) in [(&now.web, &before.web), (&now.secure, &before.secure), (&now.socks, &before.socks)] {
                if before.server.is_empty() {
                    assert!(!now.enabled, "{now:?}");
                } else {
                    assert_eq!(now, before);
                }
            }
            assert_eq!((&now.name, &now.bypass), (&before.name, &before.bypass));
        }
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn words(line: &str) -> Vec<String> {
        // `|` between arguments: service names have blanks in them.
        line.split('|').map(str::to_string).collect()
    }

    #[test]
    fn on_saves_then_sets_every_enabled_service() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        on(tmp.path(), addr("127.0.0.1:9999"), Some(addr("127.0.0.1:8889")), &mut fake).unwrap();

        // What was there is on disk, and was before anything was changed.
        assert_eq!(fake.saved_before_first_set, Some(true));
        let saved = status(tmp.path()).expect("no saved state");
        assert_eq!(saved.services, two_services());
        assert_eq!((saved.http, saved.socks), (addr("127.0.0.1:9999"), Some(addr("127.0.0.1:8889"))));

        assert_eq!(
            fake.sets,
            vec![
                words("-setwebproxy|Wi-Fi|127.0.0.1|9999"),
                words("-setsecurewebproxy|Wi-Fi|127.0.0.1|9999"),
                words("-setsocksfirewallproxy|Wi-Fi|127.0.0.1|8889"),
                // The list that was there, and what keeps this machine's own ports out of the proxy.
                words("-setproxybypassdomains|Wi-Fi|*.local|169.254/16|localhost|127.0.0.1|::1"),
                words("-setwebproxy|USB 10/100 LAN|127.0.0.1|9999"),
                words("-setsecurewebproxy|USB 10/100 LAN|127.0.0.1|9999"),
                words("-setsocksfirewallproxy|USB 10/100 LAN|127.0.0.1|8889"),
                words("-setproxybypassdomains|USB 10/100 LAN|localhost|127.0.0.1|::1|*.local"),
            ]
        );
        for service in &fake.services {
            assert_eq!(service.web, setting(true, "127.0.0.1", 9999), "{}", service.name);
            assert_eq!(service.secure, setting(true, "127.0.0.1", 9999), "{}", service.name);
            assert_eq!(service.socks, setting(true, "127.0.0.1", 8889), "{}", service.name);
        }
        // Nothing but `networksetup` reading, then setting.
        assert_eq!(fake.reads[0], words("-listallnetworkservices"));
        assert_eq!(fake.reads.len(), 1 + 2 * 4);
    }

    #[test]
    fn without_a_socks_port_the_socks_setting_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        on(tmp.path(), addr("127.0.0.1:9999"), None, &mut fake).unwrap();
        assert!(fake.sets.iter().all(|set| !set[0].contains("socks")), "{:?}", fake.sets);
        assert!(off(tmp.path(), &mut fake).unwrap());
        assert!(fake.sets.iter().all(|set| !set[0].contains("socks")), "{:?}", fake.sets);
    }

    #[test]
    fn on_twice_keeps_the_first_saved_state() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        on(tmp.path(), addr("127.0.0.1:9999"), Some(addr("127.0.0.1:8889")), &mut fake).unwrap();
        // The system now points at the proxy: saving that would lose what was there before.
        on(tmp.path(), addr("127.0.0.1:9000"), None, &mut fake).unwrap();
        let saved = status(tmp.path()).unwrap();
        assert_eq!(saved.services, two_services());
        assert_eq!(saved.http, addr("127.0.0.1:9000"));
        assert_eq!(fake.services[0].web, setting(true, "127.0.0.1", 9000));
        // And `off` still undoes the SOCKS setting the first `on` made.
        assert!(off(tmp.path(), &mut fake).unwrap());
        assert_eq!(fake.services[0].web, setting(true, "proxy.corp.test", 3128));
        assert!(!fake.services[0].socks.enabled && !fake.services[1].socks.enabled);
        assert_eq!(fake.services[0].bypass, two_services()[0].bypass);
    }

    #[test]
    fn off_restores_exactly_what_on_saved() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        on(tmp.path(), addr("127.0.0.1:9999"), Some(addr("127.0.0.1:8889")), &mut fake).unwrap();
        fake.sets.clear();
        fake.reads.clear();

        assert!(off(tmp.path(), &mut fake).unwrap());
        // From the file alone: the system is not asked what it has now.
        assert!(fake.reads.is_empty(), "{:?}", fake.reads);
        assert_eq!(
            fake.sets,
            vec![
                // A proxy that was set and on: set again.
                words("-setwebproxy|Wi-Fi|proxy.corp.test|3128"),
                // One that was set and off: set again (which switches it on), then off.
                words("-setsecurewebproxy|Wi-Fi|proxy.corp.test|3129"),
                words("-setsecurewebproxystate|Wi-Fi|off"),
                // One that was never set: off.
                words("-setsocksfirewallproxystate|Wi-Fi|off"),
                words("-setproxybypassdomains|Wi-Fi|*.local|169.254/16"),
                words("-setwebproxystate|USB 10/100 LAN|off"),
                words("-setsecurewebproxystate|USB 10/100 LAN|off"),
                words("-setsocksfirewallproxystate|USB 10/100 LAN|off"),
                words("-setproxybypassdomains|USB 10/100 LAN|Empty"),
            ]
        );
        // A setting that had no address is switched off again; the proxy's stays in its field.
        assert_eq!(fake.services[0].socks, setting(false, "127.0.0.1", 8889));
        assert_as_before(&fake.services, &two_services());
        // The saved state is used once.
        assert!(status(tmp.path()).is_none());
        assert!(!tmp.path().join(STATE_FILE).exists());
        fake.sets.clear();
        assert!(!off(tmp.path(), &mut fake).unwrap());
        assert!(fake.sets.is_empty());
    }

    #[test]
    fn off_without_saved_state_runs_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        assert!(!off(tmp.path(), &mut fake).unwrap());
        assert!(fake.reads.is_empty() && fake.sets.is_empty(), "{:?} {:?}", fake.reads, fake.sets);
        assert_eq!(fake.services, two_services());
        // Nor in a directory that is not there; and none is made.
        let nowhere = tmp.path().join("nowhere");
        assert!(!off(&nowhere, &mut fake).unwrap());
        assert!(fake.reads.is_empty() && fake.sets.is_empty() && !nowhere.exists());
        assert!(status(&nowhere).is_none());
    }

    /// The configuration directory of the earlier name, under `base`, with the state that
    /// version saved when it pointed the system at `http`; the system as it then is, and
    /// the bytes of the file.
    fn left_by_the_earlier_name(base: &Path, http: &str) -> (PathBuf, Fake, Vec<u8>) {
        let earlier = base.join(crate::migrate::EARLIER_CONFIG_DIR_NAME);
        let mut fake = Fake::new(&earlier, two_services());
        on(&earlier, addr(http), None, &mut fake).unwrap();
        fake.reads.clear();
        fake.sets.clear();
        let bytes = std::fs::read(earlier.join(STATE_FILE)).unwrap();
        (earlier, fake, bytes)
    }

    #[test]
    fn what_the_earlier_name_saved_is_put_back_while_the_system_points_at_it() {
        for http in ["127.0.0.1:9999", "[::1]:9999"] {
            let tmp = tempfile::tempdir().unwrap();
            let (earlier, mut fake, bytes) = left_by_the_earlier_name(tmp.path(), http);
            let config = tmp.path().join(crate::ca::CONFIG_DIR_NAME);
            let file = earlier.join(STATE_FILE);
            assert_eq!(off_or_earlier(&config, Some(&earlier), &mut fake).unwrap(), PutBack::Earlier(file.clone()), "{http}");
            assert_as_before(&fake.services, &two_services());
            // Only read: the file is as it was, and nothing is made in the new directory.
            assert_eq!(std::fs::read(&file).unwrap(), bytes);
            assert!(!config.exists());
            // From now on it names a proxy the system does not point at: it is passed over.
            fake.sets.clear();
            assert_eq!(off_or_earlier(&config, Some(&earlier), &mut fake).unwrap(), PutBack::EarlierNoLonger(file.clone()));
            assert!(fake.sets.is_empty(), "{:?}", fake.sets);
            assert_eq!(std::fs::read(&file).unwrap(), bytes);
        }
    }

    #[test]
    fn what_the_earlier_name_saved_is_not_put_back_over_settings_made_since() {
        let tmp = tempfile::tempdir().unwrap();
        let (earlier, mut fake, bytes) = left_by_the_earlier_name(tmp.path(), "127.0.0.1:9999");
        // Put back since by other means, and a proxy of the user's own set after that.
        fake.services = two_services();
        fake.service("USB 10/100 LAN").unwrap().web = setting(true, "proxy.home.test", 8080);
        let now = fake.services.clone();
        let file = earlier.join(STATE_FILE);
        assert_eq!(off_or_earlier(&tmp.path().join(crate::ca::CONFIG_DIR_NAME), Some(&earlier), &mut fake).unwrap(), PutBack::EarlierNoLonger(file.clone()));
        assert!(fake.sets.is_empty(), "{:?}", fake.sets);
        assert_eq!(fake.services, now);
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
    }

    #[test]
    fn a_state_of_its_own_comes_first_and_the_copy_left_in_the_earlier_directory_is_passed_over() {
        let tmp = tempfile::tempdir().unwrap();
        let (earlier, mut fake, bytes) = left_by_the_earlier_name(tmp.path(), "127.0.0.1:9999");
        // As the copy of the configuration leaves it: the same state in both directories.
        let config = tmp.path().join(crate::ca::CONFIG_DIR_NAME);
        std::fs::create_dir(&config).unwrap();
        std::fs::copy(earlier.join(STATE_FILE), config.join(STATE_FILE)).unwrap();
        assert_eq!(off_or_earlier(&config, Some(&earlier), &mut fake).unwrap(), PutBack::Saved);
        // As `off` does it: from the file alone, which is then removed.
        assert!(fake.reads.is_empty(), "{:?}", fake.reads);
        assert_as_before(&fake.services, &two_services());
        assert!(!config.join(STATE_FILE).exists());
        assert_eq!(std::fs::read(earlier.join(STATE_FILE)).unwrap(), bytes);
        // The one left in the earlier directory names a proxy the system no longer points at.
        fake.sets.clear();
        assert_eq!(off_or_earlier(&config, Some(&earlier), &mut fake).unwrap(), PutBack::EarlierNoLonger(earlier.join(STATE_FILE)));
        assert!(fake.sets.is_empty(), "{:?}", fake.sets);
        assert_as_before(&fake.services, &two_services());
    }

    #[test]
    fn without_a_saved_state_anywhere_nothing_is_run() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        let config = tmp.path().join(crate::ca::CONFIG_DIR_NAME);
        let earlier = tmp.path().join(crate::migrate::EARLIER_CONFIG_DIR_NAME);
        assert_eq!(off_or_earlier(&config, Some(&earlier), &mut fake).unwrap(), PutBack::Nothing);
        assert_eq!(off_or_earlier(&config, None, &mut fake).unwrap(), PutBack::Nothing);
        assert!(fake.reads.is_empty() && fake.sets.is_empty(), "{:?} {:?}", fake.reads, fake.sets);
        assert!(!config.exists() && !earlier.exists());
        // Without an earlier directory named (a --ca-dir of the user's), none is looked at.
        let (_, mut fake, _) = left_by_the_earlier_name(tmp.path(), "127.0.0.1:9999");
        assert_eq!(off_or_earlier(&config, None, &mut fake).unwrap(), PutBack::Nothing);
        assert!(fake.reads.is_empty() && fake.sets.is_empty(), "{:?} {:?}", fake.reads, fake.sets);
    }

    #[test]
    fn a_disabled_service_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let mut services = two_services();
        services.push(ServiceState { name: "Old VPN".to_string(), web: setting(true, "vpn.test", 1), secure: off_setting(), socks: off_setting(), bypass: vec![] });
        let mut fake = Fake::new(tmp.path(), services.clone());
        fake.listed[2] = "*Old VPN".to_string();
        on(tmp.path(), addr("127.0.0.1:9999"), None, &mut fake).unwrap();
        let touched = |calls: &[Vec<String>]| calls.iter().any(|call| call.iter().any(|arg| arg.contains("Old VPN")));
        assert!(!touched(&fake.reads) && !touched(&fake.sets), "{:?} {:?}", fake.reads, fake.sets);
        assert_eq!(fake.services[2], services[2]);
        assert_eq!(status(tmp.path()).unwrap().services, two_services());
        fake.sets.clear();
        assert!(off(tmp.path(), &mut fake).unwrap());
        assert!(!touched(&fake.sets), "{:?}", fake.sets);
        assert_eq!(fake.services[2], services[2]);
    }

    #[test]
    fn a_failed_set_restores_what_was_already_changed() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        // The first service goes through (four commands); the second's second command fails.
        struct FailOnce(Fake, usize);
        impl Runner for FailOnce {
            fn output(&mut self, program: &str, args: &[String]) -> io::Result<(i32, String)> {
                self.0.output(program, args)
            }
            fn run(&mut self, program: &str, args: &[String]) -> io::Result<i32> {
                if self.0.sets.len() == self.1 {
                    self.0.sets.push(args.to_vec());
                    return Ok(1);
                }
                self.0.run(program, args)
            }
        }
        fake.saved_before_first_set = None;
        let mut failing = FailOnce(fake, 5);
        let error = on(tmp.path(), addr("127.0.0.1:9999"), Some(addr("127.0.0.1:8889")), &mut failing).unwrap_err().to_string();
        let fake = failing.0;
        assert!(error.contains("-setsecurewebproxy") && error.contains("USB 10/100 LAN") && error.contains("exit code 1"), "{error}");
        assert!(error.contains("put back"), "{error}");
        // Both services are as they were: the one that was done and the one that was begun.
        assert_as_before(&fake.services, &two_services());
        // Nothing is left to undo.
        assert!(status(tmp.path()).is_none());
    }

    #[test]
    fn a_restore_that_fails_keeps_the_saved_state_for_another_try() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        // Every set from the third on fails: the `on`, and the putting back after it.
        fake.fail_from = Some(2);
        let error = on(tmp.path(), addr("127.0.0.1:9999"), None, &mut fake).unwrap_err().to_string();
        assert!(error.contains("system-proxy off") && error.contains(STATE_FILE), "{error}");
        assert_eq!(status(tmp.path()).unwrap().services, two_services());
        // `off` says so too, and keeps the file; once the commands work it restores.
        let error = off(tmp.path(), &mut fake).unwrap_err().to_string();
        assert!(error.contains("exit code 1") && error.contains(STATE_FILE), "{error}");
        assert!(status(tmp.path()).is_some());
        fake.fail_from = None;
        assert!(off(tmp.path(), &mut fake).unwrap());
        assert_as_before(&fake.services, &two_services());
        assert!(status(tmp.path()).is_none());
    }

    #[test]
    fn an_address_nothing_can_connect_to_is_refused_before_anything_is_read() {
        let tmp = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        for (http, socks) in [("0.0.0.0:9999", None), ("127.0.0.1:0", None), ("127.0.0.1:9999", Some("[::]:8889"))] {
            let error = on(tmp.path(), addr(http), socks.map(addr), &mut fake).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        }
        assert!(fake.reads.is_empty() && fake.sets.is_empty());
        assert!(status(tmp.path()).is_none());
    }

    #[test]
    fn a_saved_state_that_cannot_be_read_is_not_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(STATE_FILE), b"{ not json").unwrap();
        let mut fake = Fake::new(tmp.path(), two_services());
        let error = on(tmp.path(), addr("127.0.0.1:9999"), None, &mut fake).unwrap_err().to_string();
        assert!(error.contains(STATE_FILE), "{error}");
        assert!(off(tmp.path(), &mut fake).is_err());
        assert!(fake.sets.is_empty());
        assert_eq!(std::fs::read(tmp.path().join(STATE_FILE)).unwrap(), b"{ not json");
    }

    #[test]
    fn the_saved_state_is_private_and_says_which_proxy_it_is_for() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("config");
        let mut fake = Fake::new(&dir, two_services());
        on(&dir, addr("127.0.0.1:9999"), None, &mut fake).unwrap();
        assert_eq!(std::fs::metadata(dir.join(STATE_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(points_at(&dir, addr("127.0.0.1:9999")));
        // A proxy on every interface is the one the system reaches on 127.0.0.1.
        assert!(points_at(&dir, addr("0.0.0.0:9999")));
        assert!(!points_at(&dir, addr("127.0.0.1:8889")));
        assert!(!points_at(tmp.path(), addr("127.0.0.1:9999")));
    }

    #[test]
    fn what_networksetup_prints_is_read_as_it_prints_it() {
        // Copied from a real `networksetup -getwebproxy`: a blank after `Server:` when there is none.
        let none = parse_setting("Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n").unwrap();
        assert_eq!(none, off_setting());
        let set = parse_setting("Enabled: Yes\nServer: proxy.corp.test\nPort: 3128\nAuthenticated Proxy Enabled: 1\n").unwrap();
        assert_eq!(set, ProxySetting { enabled: true, server: "proxy.corp.test".into(), port: 3128, authenticated: true });
        assert!(parse_setting("** Error: Unable to find item in network database.\n").is_err());
        assert_eq!(parse_bypass("*.local\n169.254/16\n"), vec!["*.local", "169.254/16"]);
        assert!(parse_bypass("There aren't any bypass domains set on Wi-Fi.\n").is_empty());
        assert_eq!(
            parse_services("An asterisk (*) denotes that a network service is disabled.\nThunderbolt Bridge\nWi-Fi\n*Old VPN\niPhone USB\n"),
            vec!["Thunderbolt Bridge", "Wi-Fi", "iPhone USB"]
        );
    }
}
