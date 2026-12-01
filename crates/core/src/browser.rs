//! A browser on this machine through the proxy (stage 6, task 6): Google Chrome or
//! Chromium, started by the proxy with a profile of its own.
//!
//! **The recipe** is the one the stage 6 spike proved, with Chromium 126 and again with
//! Google Chrome 158 (`docs/superpowers/findings/2026-11-30-h3-chrome-spike.md`,
//! "Recommendation for Task 6"; `docs/superpowers/findings/2026-11-30-h3-chrome158-rerun.md`,
//! "Recommended flag set for Task 6"):
//!
//! - `BREAKPAD_DUMP_LOCATION=<profile>/Crashpad` in its environment. **Mandatory**: Google
//!   Chrome on macOS always starts its crash handler, with its database under the *default*
//!   Chrome directory, whatever `--user-data-dir` and `--disable-breakpad` say (rerun, "Read
//!   this first"). Without it a launched Chrome writes into the user's own Chrome's Crashpad
//!   directory. [`check`] refuses a command line without it.
//! - `--user-data-dir=<config dir>/browser-profile`: a profile of its own (made 0700). The
//!   pin below is only honoured with it (spike, 6: `CanAcceptUntrustedExchangesIfNeeded`).
//! - `--host-resolver-rules=MAP * 127.0.0.1:<P>, EXCLUDE localhost`: every host the browser
//!   looks up is the proxy's port, for TCP and for QUIC alike (spike, 1–2: the port is carried
//!   to QUIC), on the HTTP port's own loopback address ([`resolver_addr`]). `localhost` stays the browser's own (a development server by that name is
//!   reached directly); `127.0.0.1:<port>` is mapped and so reaches such a server through the
//!   proxy, which lets a client on this machine reach local targets.
//! - `--ignore-certificate-errors-spki-list=<base64 SHA-256 of the CA's SPKI>`: one pin for
//!   every host, since the proxy sends its CA after every leaf (spike, 4).
//! - `--origin-to-force-quic-on=…`: which hosts may use QUIC with a certificate of an
//!   unknown root (spike, 3). `host:1,…` (an unused port: nothing is forced, the listed hosts
//!   upgrade through the site's own `Alt-Svc`, as Chrome does) or `*` (every https origin
//!   over QUIC from the first request, no TCP fallback).
//! - `--no-proxy-server`: any proxy setting switches QUIC off (spike, 6, e8).
//! - `--test-type`: no warning bar about the flags (rerun: 56 px without it).
//! - `--use-mock-keychain`: the login keychain is neither read nor written; the profile is
//!   then protected by a fixed password only, i.e. it is cleartext (rerun, "Keychain").
//! - `--no-first-run --no-default-browser-check` and the quiet set of the finding, then the
//!   start URL.
//!
//! **Quitting** (spike and rerun, "Quitting cleanly"): `SIGTERM` to the process the proxy
//! started, a wait (it took at most 0.2 s), then a look for leftovers: processes whose
//! arguments name this profile as theirs (`--user-data-dir=<profile>`, or the crash
//! handler's `--database=<profile>/Crashpad`). Nothing else is ever signalled.
//!
//! **Which browser**: Google Chrome (a channel of it), Chromium or Chrome for Testing, by
//! the `CFBundleIdentifier` of its app bundle ([`which_browser`]): the recipe is their
//! switches, and another browser would ignore them.
//!
//! **The profile's lock** ([`OWNER_FILE`]): which proxy launched the browser that runs on the
//! profile. A launch ends what a proxy that is gone left there, and refuses (unless asked to
//! take over) what another running proxy launched; a quit never ends another running
//! proxy's browser.
//!
//! The proxy launches at most one browser at a time; it quits it when it stops.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::listener::Shared;

/// The profile's directory, in the configuration directory.
pub const PROFILE_DIR: &str = "browser-profile";

/// What the last launch was (browser, mode, hosts), in the configuration directory: what
/// the next one is offered.
pub const SETTINGS_FILE: &str = "browser.json";

/// The page a browser opens with when none is asked for.
pub const START_URL: &str = "about:blank";

/// What the browser writes on stdout and stderr, in its profile.
pub const LOG_FILE: &str = "geist-launch.log";

/// The profile's lock, in the profile: which proxy launched the browser that runs on it.
pub const OWNER_FILE: &str = "geist-owner.json";

/// How long the browser is given to end after SIGTERM before it is killed. Chrome took at
/// most 0.2 s in the spike.
pub const QUIT_WAIT: Duration = Duration::from_secs(5);

/// How long what is left of it (helpers, the crash handler) is given after SIGTERM.
pub const LEFTOVER_WAIT: Duration = Duration::from_secs(2);

/// The most hosts the proxy keeps of those that offered HTTP/3, and a launch may list.
pub const MAX_HOSTS: usize = 1024;

/// The switches of the spike's quiet set (chrome-launcher's `flags.ts` and Puppeteer's),
/// after the profile, the rule, the pin, QUIC, the proxy, `--test-type` and the keychain.
const QUIET: [&str; 14] = [
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-default-apps",
    "--metrics-recording-only",
    "--disable-domain-reliability",
    "--disable-client-side-phishing-detection",
    "--disable-breakpad",
    "--no-pings",
    "--disable-search-engine-choice-screen",
    "--disable-component-extensions-with-background-pages",
    "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater,AutofillServerCommunication,PrivacySandboxSettings4",
];

/// Which hosts may speak QUIC (HTTP/3) with the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H3Hosts {
    /// Real behaviour: these hosts may upgrade to HTTP/3 when their site offers it
    /// (`Alt-Svc`), as Chrome does; every other host stays on TCP.
    Listed(Vec<String>),
    /// HTTP/3 everywhere: every https origin over QUIC from its first request.
    All,
}

impl H3Hosts {
    /// `hosts` or `all`, as the control socket and `browser.json` say it.
    pub fn mode(&self) -> &'static str {
        match self {
            H3Hosts::Listed(_) => "hosts",
            H3Hosts::All => "all",
        }
    }

    pub fn hosts(&self) -> &[String] {
        match self {
            H3Hosts::Listed(hosts) => hosts,
            H3Hosts::All => &[],
        }
    }

    /// What it means, in words.
    pub fn said(&self) -> String {
        match self {
            H3Hosts::Listed(hosts) if hosts.is_empty() => "real behaviour, no host listed: every host over TCP (HTTP/2, HTTP/1.1), none over HTTP/3".to_string(),
            H3Hosts::Listed(hosts) => format!("real behaviour: HTTP/3 for {} where the site offers it (Alt-Svc); every other host over TCP", hosts.join(", ")),
            H3Hosts::All => "HTTP/3 everywhere: every https site over QUIC from its first request, with no fallback to TCP".to_string(),
        }
    }
}

/// What a browser is launched with.
#[derive(Debug, Clone)]
pub struct Launch {
    pub executable: PathBuf,
    /// The proxy's configuration directory: the profile is made in it.
    pub config_dir: PathBuf,
    /// Where every host the browser looks up is sent, for TCP and UDP: the proxy's HTTP
    /// port, on its loopback address ([`resolver_addr`]).
    pub at: std::net::SocketAddrV4,
    /// The base64 SHA-256 of the CA's SubjectPublicKeyInfo ([`crate::Ca::spki_pin`]).
    pub pin: String,
    pub hosts: H3Hosts,
    /// The page it opens with.
    pub url: String,
}

/// Where a launched browser is sent: the proxy's HTTP port, on its own address when that is
/// one of loopback (127.0.0.0/8), on 127.0.0.1 when the port is on every address. A port on
/// no loopback address of IPv4 is refused: the browser's rule names one IPv4 address, and
/// its TCP and its UDP must both reach the proxy there.
pub fn resolver_addr(http: std::net::SocketAddr) -> Result<std::net::SocketAddrV4, String> {
    match http.ip() {
        std::net::IpAddr::V4(ip) if ip.is_loopback() => Ok(std::net::SocketAddrV4::new(ip, http.port())),
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => Ok(std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, http.port())),
        _ => Err(format!("browser: the proxy's HTTP port is {http}: a launched browser is sent to an address of 127.0.0.0/8 (or 127.0.0.1 for a port on every address), which that is not")),
    }
}

/// Whether `--host-resolver-rules` sends every host to an address of 127.0.0.0/8:
/// `MAP * 127.x.y.z:PORT`, then nothing or `, EXCLUDE …`.
fn maps_to_loopback(rule: &str) -> bool {
    let Some((ip, rest)) = rule.strip_prefix("MAP * ").and_then(|to| to.split_once(':')) else { return false };
    let (port, after) = rest.split_once(',').map_or((rest, None), |(port, after)| (port, Some(after)));
    ip.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
        && port.parse::<u16>().is_ok_and(|port| port != 0)
        && after.is_none_or(|after| after.trim_start().starts_with("EXCLUDE "))
}

/// The browsers a launch takes, by the `CFBundleIdentifier` of their app bundle: those whose
/// switches the recipe is. Another browser (Safari, Firefox) ignores them: it would open the
/// user's own profile, go round the proxy, and still have the proxy port take it for its
/// browser.
pub const BROWSERS: [(&str, &str); 6] = [
    ("com.google.Chrome", "Google Chrome"),
    ("com.google.Chrome.beta", "Google Chrome Beta"),
    ("com.google.Chrome.dev", "Google Chrome Dev"),
    ("com.google.Chrome.canary", "Google Chrome Canary"),
    ("org.chromium.Chromium", "Chromium"),
    ("com.google.chrome.for.testing", "Chrome for Testing"),
];

/// The app bundle whose program `program` is: `<name>.app/Contents/MacOS/<program>`.
pub fn bundle_of(program: &Path) -> Option<PathBuf> {
    let macos = program.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    (macos.file_name()? == "MacOS" && contents.file_name()? == "Contents" && app.extension()? == "app").then(|| app.to_path_buf())
}

/// A bundle's `CFBundleIdentifier`, as `plutil` reads its `Info.plist` (XML or binary).
fn bundle_identifier(app: &Path) -> Result<String, String> {
    let plist = app.join("Contents").join("Info.plist");
    let out = Command::new("/usr/bin/plutil")
        .args(["-extract", "CFBundleIdentifier", "raw", "-o", "-"])
        .arg(&plist)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{} could not be read (plutil: {e})", plist.display()))?;
    let identifier = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || identifier.is_empty() {
        return Err(format!("{} names no CFBundleIdentifier", plist.display()));
    }
    Ok(identifier)
}

/// Which browser a program is: Google Chrome (a channel of it), Chromium or Chrome for
/// Testing, as its app bundle's identifier says; anything else is refused before it is
/// started. On macOS a browser is an app bundle, and a program outside one is refused too;
/// elsewhere there are no bundles, and the program's name must say Chrome or Chromium.
pub fn which_browser(program: &Path) -> Result<&'static str, String> {
    let wanted = "only Google Chrome, Chromium or Chrome for Testing is launched: the recipe is their switches";
    if cfg!(target_os = "macos") {
        let app = bundle_of(program).ok_or_else(|| format!("{} is not the program of an app bundle (on macOS a browser is one: name it, e.g. /Applications/Chromium.app); {wanted}", program.display()))?;
        let identifier = bundle_identifier(&app)?;
        return BROWSERS.iter().find(|(id, _)| *id == identifier).map(|(_, name)| *name).ok_or_else(|| format!("{} is {identifier}, not a browser the proxy launches; {wanted}", app.display()));
    }
    let name = program.file_name().map(|name| name.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if name.contains("chrom") {
        Ok(if name.contains("chromium") { "Chromium" } else { "Google Chrome" })
    } else {
        Err(format!("{} is not named as Chrome or Chromium is; {wanted}", program.display()))
    }
}

/// A browser's arguments and what is put into its environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandLine {
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// `<config dir>/browser-profile`.
pub fn profile_dir(config_dir: &Path) -> PathBuf {
    config_dir.join(PROFILE_DIR)
}

/// The command line of a launch: the recipe of the module's documentation, in the order
/// of the findings' recommended flag set.
pub fn command_line(launch: &Launch) -> CommandLine {
    let profile = profile_dir(&launch.config_dir);
    let mut args = vec![
        format!("--user-data-dir={}", profile.display()),
        format!("--host-resolver-rules=MAP * {}, EXCLUDE localhost", launch.at),
        format!("--ignore-certificate-errors-spki-list={}", launch.pin),
    ];
    match &launch.hosts {
        H3Hosts::All => args.push("--origin-to-force-quic-on=*".to_string()),
        // Port 1: nothing is forced; the hosts are let use QUIC with a root Chrome does
        // not know, when their site offers it (spike, 3c). No host, no flag: no QUIC.
        H3Hosts::Listed(hosts) if !hosts.is_empty() => {
            args.push(format!("--origin-to-force-quic-on={}", hosts.iter().map(|host| format!("{host}:1")).collect::<Vec<_>>().join(",")));
        }
        H3Hosts::Listed(_) => {}
    }
    args.extend(["--no-proxy-server", "--test-type", "--use-mock-keychain"].map(str::to_string));
    args.extend(QUIET.map(str::to_string));
    args.push(launch.url.clone());
    CommandLine { args, env: vec![("BREAKPAD_DUMP_LOCATION".to_string(), profile.join("Crashpad").display().to_string())] }
}

/// The switches a launched browser may be given: the recipe's, and nothing else.
fn allowed(name: &str) -> bool {
    matches!(name, "user-data-dir" | "host-resolver-rules" | "ignore-certificate-errors-spki-list" | "origin-to-force-quic-on" | "no-proxy-server" | "test-type" | "use-mock-keychain")
        || QUIET.iter().any(|flag| flag.trim_start_matches('-').split('=').next() == Some(name))
}

/// A path that stays where it says: absolute, and without `..`.
fn plain(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|part| part == Component::ParentDir)
}

/// Whether a command line may be started for a profile in `config_dir`: the launcher's
/// guard, as the rerun's spike had it (`check_browser_args`). It refuses anything that could
/// let the browser touch the user's own Chrome or go round the proxy:
///
/// - `BREAKPAD_DUMP_LOCATION` once, inside the profile (else Google Chrome's crash handler
///   writes into the default Chrome directory);
/// - `--user-data-dir` once, the profile in `config_dir`; `--use-mock-keychain` once;
/// - `--host-resolver-rules` once, mapping every host to `127.0.0.1`; the pin once;
/// - `--no-proxy-server`, and no other switch than the recipe's (a `--proxy-server` would
///   switch QUIC off; `-x` is a switch to Chromium as well as `--x`, and the last one wins);
/// - no bare `--` (it ends the switches), and at most one page.
pub fn check(line: &CommandLine, config_dir: &Path) -> Result<(), String> {
    let refused = |why: String| Err(format!("the browser was not started: {why}"));
    let profile = profile_dir(config_dir);
    if !plain(&profile) {
        return refused(format!("the profile {} is not an absolute path without `..`", profile.display()));
    }
    let breakpad: Vec<&String> = line.env.iter().filter(|(name, _)| name == "BREAKPAD_DUMP_LOCATION").map(|(_, value)| value).collect();
    match breakpad.as_slice() {
        [dumps] if plain(Path::new(dumps)) && Path::new(dumps).starts_with(&profile) => {}
        _ => {
            return refused(format!(
                "BREAKPAD_DUMP_LOCATION must be set once, inside the profile {}: without it Google Chrome's crash handler writes into the user's own Chrome directory",
                profile.display()
            ));
        }
    }
    let mut switches: Vec<(&str, Option<&str>)> = Vec::new();
    let mut pages = 0;
    for arg in &line.args {
        if arg == "--" {
            return refused("a bare `--` ends the switches".to_string());
        }
        match arg.strip_prefix('-') {
            Some(switch) => {
                let switch = switch.strip_prefix('-').unwrap_or(switch);
                let (name, value) = switch.split_once('=').map_or((switch, None), |(name, value)| (name, Some(value)));
                if !allowed(name) {
                    return refused(format!("`{arg}` is not a switch of the recipe"));
                }
                switches.push((name, value));
            }
            None => pages += 1,
        }
    }
    if pages > 1 {
        return refused("more than one page to open".to_string());
    }
    let once = |name: &str| -> Result<Option<&str>, String> {
        match switches.iter().filter(|(have, _)| *have == name).collect::<Vec<_>>().as_slice() {
            [(_, value)] => Ok(*value),
            [] => Err(format!("the browser was not started: --{name} is missing")),
            _ => Err(format!("the browser was not started: --{name} is given more than once")),
        }
    };
    if once("user-data-dir")? != Some(profile.to_string_lossy().as_ref()) {
        return refused(format!("--user-data-dir must be the profile {}", profile.display()));
    }
    if !once("host-resolver-rules")?.is_some_and(maps_to_loopback) {
        return refused("--host-resolver-rules must map every host to an address of 127.0.0.0/8 (MAP * 127.0.0.1:PORT)".to_string());
    }
    if once("ignore-certificate-errors-spki-list")?.is_none_or(str::is_empty) {
        return refused("--ignore-certificate-errors-spki-list names no key".to_string());
    }
    once("use-mock-keychain")?;
    once("no-proxy-server")?;
    Ok(())
}

/// A host as `--origin-to-force-quic-on` can carry it, in lower case: letters, digits,
/// dashes and dots, labels that are not empty and do not begin with a dash. `None` for
/// anything else (a comma or a colon would change the flag).
pub fn valid_host(host: &str) -> Option<String> {
    let host = host.trim().to_ascii_lowercase();
    let label = |label: &str| !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (host.len() <= 253 && host.split('.').all(label)).then_some(host)
}

/// Whether an `Alt-Svc` field value offers HTTP/3: an alternative whose protocol is `h3`
/// (RFC 7838: `protocol-id=alt-authority`, the id case-sensitive as ALPN ids are).
pub fn offers_h3(alt_svc: &[u8]) -> bool {
    String::from_utf8_lossy(alt_svc).split(',').any(|alternative| alternative.trim().split('=').next().map(str::trim) == Some("h3"))
}

/// The program inside an application bundle (`Google Chrome.app` →
/// `Google Chrome.app/Contents/MacOS/Google Chrome`); anything else as it is.
pub fn executable_of(path: &Path) -> PathBuf {
    match path.file_name().and_then(|name| name.to_str()).and_then(|name| name.strip_suffix(".app")) {
        Some(name) => path.join("Contents").join("MacOS").join(name),
        None => path.to_path_buf(),
    }
}

/// The browser a launch takes when none is named: Google Chrome if it is installed, else
/// Chromium (in `/Applications`, then in the user's own `Applications`).
pub fn default_executable() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let roots = [Some(PathBuf::from("/Applications")), home.map(|home| home.join("Applications"))];
    ["Google Chrome.app", "Chromium.app"]
        .iter()
        .flat_map(|app| roots.iter().flatten().map(move |root| executable_of(&root.join(app))))
        .find(|program| program.is_file())
}

/// Whether the program is Google Chrome: it wakes Google's updater about 19 s after it
/// starts, which talks to Google directly, outside the proxy (rerun, "Delayed startup work").
pub fn is_google_chrome(executable: &Path) -> bool {
    executable.to_string_lossy().contains("Google Chrome")
}

/// What is said of Google Chrome's updater wherever a launch is offered.
pub const UPDATER_NOTE: &str = "Google Chrome wakes its updater about 19 s after it starts: the updater is a program of its own and goes to Google directly, outside the proxy";

/// Whether a process's command line names `profile` as its own: a helper's
/// `--user-data-dir=<profile>`, the crash handler's `--database=<profile>/Crashpad`. A
/// program that only mentions the path is not.
fn ours(command: &str, profile: &str) -> bool {
    [format!("--user-data-dir={profile}"), format!("--database={profile}/Crashpad")].iter().any(|needle| {
        command.match_indices(needle.as_str()).any(|(at, _)| matches!(command[at + needle.len()..].chars().next(), None | Some(' ') | Some('/')))
    })
}

/// A process the leftover check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leftover {
    pub pid: u32,
    pub command: String,
    /// `SIGTERM`, `SIGKILL` (it did not end on SIGTERM), or `gone` (it ended before).
    pub ended: &'static str,
}

/// The processes of this user that name `profile` as their own, from `ps`.
fn named(profile: &Path) -> Vec<(u32, String)> {
    let Ok(out) = Command::new(if cfg!(target_os = "macos") { "/bin/ps" } else { "ps" }).args(["-axww", "-o", "pid=", "-o", "command="]).output() else { return Vec::new() };
    let profile = profile.to_string_lossy();
    let me = std::process::id();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (pid, command) = line.trim_start().split_once(' ')?;
            Some((pid.parse::<u32>().ok()?, command.trim().to_string()))
        })
        .filter(|(pid, command)| *pid != me && ours(command, &profile))
        .collect()
}

/// Sends `signal` to `pid`.
fn signal(pid: u32, signal: Signal) {
    #[cfg(target_os = "macos")]
    {
        let number = match signal {
            Signal::Term => libc::SIGTERM,
            Signal::Kill => libc::SIGKILL,
        };
        if let Ok(pid) = i32::try_from(pid) {
            // SAFETY: kill(2) with a pid > 0 and a signal number; it touches no memory.
            unsafe { libc::kill(pid, number) };
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let name = match signal {
            Signal::Term => "-TERM",
            Signal::Kill => "-KILL",
        };
        let _ = Command::new("kill").args([name, &pid.to_string()]).output();
    }
}

#[derive(Clone, Copy)]
enum Signal {
    Term,
    Kill,
}

/// Ends what is left that names `profile` as its own: SIGTERM, a wait of at most `within`,
/// SIGKILL for what is still there. Each is looked for again before it is signalled: only
/// what still names the profile is.
pub fn end_leftovers(profile: &Path, within: Duration) -> Vec<Leftover> {
    let found = named(profile);
    for (pid, _) in &found {
        signal(*pid, Signal::Term);
    }
    let deadline = Instant::now() + within;
    let mut left: Vec<u32> = found.iter().map(|(pid, _)| *pid).collect();
    while !left.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
        let still: Vec<u32> = named(profile).into_iter().map(|(pid, _)| pid).collect();
        left.retain(|pid| still.contains(pid));
    }
    let still: Vec<u32> = named(profile).into_iter().map(|(pid, _)| pid).collect();
    found
        .into_iter()
        .map(|(pid, command)| {
            let ended = if still.contains(&pid) {
                signal(pid, Signal::Kill);
                "SIGKILL"
            } else {
                "SIGTERM"
            };
            Leftover { pid, command, ended }
        })
        .collect()
}

/// How a quit went.
#[derive(Debug, Clone)]
pub struct Quit {
    pub pid: u32,
    /// In words: how the browser's own process ended.
    pub how: String,
    pub leftovers: Vec<Leftover>,
}

impl Quit {
    pub fn json(&self) -> Value {
        json!({
            "pid": self.pid,
            "how": self.how,
            "leftovers": self.leftovers.iter().map(|left| json!({"pid": left.pid, "command": left.command, "ended": left.ended})).collect::<Vec<_>>(),
        })
    }
}

/// A browser the proxy started.
pub struct Running {
    child: Child,
    pub pid: u32,
    pub executable: PathBuf,
    pub profile: PathBuf,
    pub hosts: H3Hosts,
    pub url: String,
    pub args: Vec<String>,
    /// When it was started (the time of the index).
    pub since: String,
    /// Which browser it is, by its bundle ([`which_browser`]).
    pub browser: &'static str,
}

impl Running {
    /// Whether its own process is still there.
    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn json(&self) -> Value {
        json!({
            "pid": self.pid,
            "executable": self.executable.display().to_string(),
            "browser": self.browser,
            "profile": self.profile.display().to_string(),
            "mode": self.hosts.mode(),
            "hosts": self.hosts.hosts(),
            "url": self.url,
            "since": self.since,
        })
    }

    /// SIGTERM, without waiting: for a proxy that is let go of and cannot wait.
    pub fn terminate(&mut self) {
        if self.alive() {
            signal(self.pid, Signal::Term);
        }
    }

    /// Ends it: SIGTERM to its process, a wait of at most `within` (then SIGKILL), and
    /// then, when `sweep`, the leftover check by the profile ([`end_leftovers`]): not when
    /// the profile is another proxy's now (it took it over). Blocking.
    pub fn quit(mut self, within: Duration, sweep: bool) -> Quit {
        let pid = self.pid;
        let how = match self.child.try_wait() {
            Ok(Some(status)) => format!("it had ended already ({status})"),
            _ => {
                signal(pid, Signal::Term);
                let deadline = Instant::now() + within;
                loop {
                    match self.child.try_wait() {
                        Ok(Some(status)) => break format!("ended on SIGTERM ({status})"),
                        Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                        _ => {
                            let _ = self.child.kill();
                            let _ = self.child.wait();
                            break format!("did not end within {} s of SIGTERM: killed (SIGKILL)", within.as_secs_f32());
                        }
                    }
                }
            }
        };
        Quit { pid, how, leftovers: if sweep { end_leftovers(&self.profile, LEFTOVER_WAIT) } else { Vec::new() } }
    }
}

// ── The profile's lock ──────────────────────────────────────────────────────────────────────

/// One launch or quit at a time in this process, whichever proxy asks: what is decided by
/// the profile's lock and its processes is not changed underneath. (The slot of a proxy's
/// browser is locked only for a moment: the proxy port asks it on every connection.)
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A run's own id among proxies, for the profile's lock: two proxies in one process have one
/// process id.
pub(crate) fn new_instance() -> String {
    let mut id = [0u8; 8];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id);
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// What [`OWNER_FILE`] says, when it is there and is JSON.
fn read_owner(profile: &Path) -> Option<Value> {
    serde_json::from_slice::<Value>(&fs::read(profile.join(OWNER_FILE)).ok()?).ok().filter(Value::is_object)
}

/// The lock of a launch: the proxy's process and run, its control socket and HTTP port,
/// and the browser's process. Written 0600, whole or not at all.
fn write_owner(profile: &Path, shared: &Shared, running: &Running) {
    let owner = json!({
        "proxy_pid": std::process::id(),
        "instance": shared.instance,
        "control": shared.control.as_ref().map(|path| path.display().to_string()),
        "http": shared.http_addr.to_string(),
        "browser_pid": running.pid,
        "since": running.since,
    });
    let tmp = profile.join(format!("{OWNER_FILE}.tmp"));
    let written = fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp).and_then(|mut file| {
        use std::io::Write as _;
        file.write_all(format!("{owner:#}\n").as_bytes())
    });
    if written.is_ok() {
        let _ = fs::rename(&tmp, profile.join(OWNER_FILE));
    }
}

/// The lock goes when the browser of the proxy that wrote it is quit; another's stays.
fn remove_owner_if_ours(profile: &Path, shared: &Shared) {
    if read_owner(profile).is_some_and(|owner| owner["instance"].as_str() == Some(shared.instance.as_str())) {
        let _ = fs::remove_file(profile.join(OWNER_FILE));
    }
}

/// Whether process `pid` is there (a zombie is not).
fn pid_alive(pid: u32) -> bool {
    pid != 0
        && Command::new(if cfg!(target_os = "macos") { "/bin/ps" } else { "ps" }).args(["-o", "stat=", "-p", &pid.to_string()]).output().is_ok_and(|out| {
            let stat = String::from_utf8_lossy(&out.stdout);
            out.status.success() && !stat.trim().is_empty() && !stat.trim().starts_with('Z')
        })
}

/// The lock of the profile when it is another proxy's that is still running: its process is
/// there and, when it has a control socket, that socket answers (a process id can be used
/// again; a socket that answers is a proxy). `None` when there is no lock, it is this
/// proxy's, or its proxy is gone (killed).
fn other_owner(profile: &Path, shared: &Shared) -> Option<Value> {
    let owner = read_owner(profile)?;
    if owner["instance"].as_str() == Some(shared.instance.as_str()) {
        return None;
    }
    let pid = owner["proxy_pid"].as_u64().and_then(|pid| u32::try_from(pid).ok())?;
    if !pid_alive(pid) {
        return None;
    }
    let alive = match owner["control"].as_str().map(PathBuf::from) {
        // This proxy's own socket: whoever had it before is not there any more.
        Some(path) if shared.control.as_deref() == Some(path.as_path()) => false,
        Some(path) => std::os::unix::net::UnixStream::connect(&path).is_ok(),
        // A proxy without a control socket is told by its process alone.
        None => true,
    };
    alive.then_some(owner)
}

/// Another proxy, in words: its process and its control socket.
fn who(owner: &Value) -> String {
    match owner["control"].as_str() {
        Some(control) => format!("the proxy pid {} (control socket {control})", owner["proxy_pid"]),
        None => format!("the proxy pid {} (no control socket)", owner["proxy_pid"]),
    }
}

/// Starts a browser: makes its profile (0700), builds the command line, has [`check`] pass
/// it, and starts the program in a process group of its own (an interrupt of the proxy's
/// terminal is the proxy's, which then quits the browser in order), its output into
/// [`LOG_FILE`] in the profile. The program must be a file, and a browser the recipe is
/// for ([`which_browser`]).
pub fn start(launch: &Launch) -> io::Result<Running> {
    let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
    if !launch.executable.is_file() {
        return Err(invalid(format!("the browser was not started: there is no program at {}", launch.executable.display())));
    }
    let browser = which_browser(&launch.executable).map_err(|why| invalid(format!("the browser was not started: {why}")))?;
    let line = command_line(launch);
    check(&line, &launch.config_dir).map_err(invalid)?;
    let profile = profile_dir(&launch.config_dir);
    match fs::symlink_metadata(&profile) {
        Ok(found) if !found.is_dir() => return Err(invalid(format!("the browser was not started: {} is there and is not a directory", profile.display()))),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::DirBuilder::new().recursive(true).mode(0o700).create(&profile)?,
        Err(e) => return Err(e),
    }
    // The profile is cleartext (the mock keychain): this user's alone.
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o700))?;
    let log = fs::OpenOptions::new().create(true).append(true).mode(0o600).open(profile.join(LOG_FILE))?;
    let child = Command::new(&launch.executable)
        .args(&line.args)
        .envs(line.env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("the browser was not started: {}: {e}", launch.executable.display())))?;
    Ok(Running {
        pid: child.id(),
        child,
        executable: launch.executable.clone(),
        profile,
        hosts: launch.hosts.clone(),
        url: launch.url.clone(),
        args: line.args,
        since: crate::render::index_time(time::OffsetDateTime::now_utc()),
        browser,
    })
}

// ── The proxy's side ───────────────────────────────────────────────────────────────────────

/// What `browser.json` keeps of the last launch.
fn load_settings(config_dir: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(config_dir.join(SETTINGS_FILE)).ok()?).ok()
}

fn save_settings(config_dir: &Path, running: &Running) {
    let settings = json!({"executable": running.executable.display().to_string(), "mode": running.hosts.mode(), "hosts": running.hosts.hosts()});
    let tmp = config_dir.join(format!("{SETTINGS_FILE}.tmp"));
    let written = fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp).and_then(|mut file| {
        use std::io::Write as _;
        file.write_all(format!("{settings:#}\n").as_bytes())
    });
    if written.is_ok() {
        let _ = fs::rename(&tmp, config_dir.join(SETTINGS_FILE));
    }
}

/// The hosts a launch that names none is offered: those whose responses offered HTTP/3 in
/// this run, and those of the last launch.
fn offered_hosts(shared: &Shared) -> Vec<String> {
    let mut hosts = shared.session.h3_hosts();
    if let Some(last) = load_settings(&shared.config_dir) {
        hosts.extend(last["hosts"].as_array().into_iter().flatten().filter_map(|host| host.as_str()).filter_map(valid_host));
    }
    hosts.sort();
    hosts.dedup();
    hosts.truncate(MAX_HOSTS);
    hosts
}

/// Whether a browser the proxy launched is running: while one is, the proxy port takes
/// what it sends without `CONNECT` ([`crate::tls::transparent`]).
pub(crate) fn runs(shared: &Shared) -> bool {
    shared.browser.lock().unwrap_or_else(|e| e.into_inner()).as_mut().is_some_and(Running::alive)
}

/// The proxy stops: the browser it launched is quit (it can reach nothing without the
/// proxy). Waited for, within [`QUIT_WAIT`] and [`LEFTOVER_WAIT`].
pub(crate) async fn quit_on_stop(shared: &Arc<Shared>) {
    let shared = shared.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let running = shared.browser.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(running) = running {
            let profile = running.profile.clone();
            running.quit(QUIT_WAIT, other_owner(&profile, &shared).is_none());
            remove_owner_if_ours(&profile, &shared);
        }
    })
    .await;
}

/// The proxy is let go of without a stop: SIGTERM, nothing waited for.
pub(crate) fn terminate_on_drop(shared: &Shared) {
    if let Some(running) = shared.browser.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        running.terminate();
        remove_owner_if_ours(&running.profile, shared);
    }
}

/// The answer to `{"cmd":"browser","op":"status"|"launch"|"quit",…}` on the control socket.
/// A launch and a quit look for processes and wait for them: on a thread for blocking work.
pub(crate) async fn control(shared: &Arc<Shared>, asked: &Value) -> Value {
    let refused = |error: String| json!({"ok": false, "error": error});
    let (blocking, asked) = (shared.clone(), asked.clone());
    let done = match asked["op"].as_str() {
        Some("status") => return status(shared),
        Some("launch") => tokio::task::spawn_blocking(move || launch(&blocking, &asked).unwrap_or_else(refused)).await,
        Some("quit") => tokio::task::spawn_blocking(move || quit(&blocking).unwrap_or_else(refused)).await,
        _ => return refused("browser: \"op\" must be \"status\", \"launch\" or \"quit\"".to_string()),
    };
    done.unwrap_or_else(|e| refused(format!("browser: it failed: {e}")))
}

/// `quit`: the browser this proxy launched, then what is left on its profile. Not when the
/// profile is another proxy's that is still running: its browser is that proxy's to quit.
fn quit(shared: &Arc<Shared>) -> Result<Value, String> {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let running = shared.browser.lock().unwrap_or_else(|e| e.into_inner()).take();
    let profile = profile_dir(&shared.config_dir);
    let other = other_owner(&profile, shared);
    let reply = match running {
        Some(running) => json!({"ok": true, "quit": running.quit(QUIT_WAIT, other.is_none()).json()}),
        None => match other {
            Some(owner) if !named(&profile).is_empty() => {
                return Err(format!("browser: this proxy launched none; the browser on the profile {} was launched by {}, which still runs: quit it there", profile.display(), who(&owner)));
            }
            // What a proxy before it left (killed) is still ended.
            _ => {
                let leftovers: Vec<Value> = end_leftovers(&profile, LEFTOVER_WAIT).iter().map(|left| json!({"pid": left.pid, "command": left.command, "ended": left.ended})).collect();
                json!({"ok": true, "quit": null, "leftovers": leftovers})
            }
        },
    };
    if other.is_none() {
        let _ = fs::remove_file(profile.join(OWNER_FILE));
    }
    Ok(reply)
}

fn status(shared: &Shared) -> Value {
    let running = shared.browser.lock().unwrap_or_else(|e| e.into_inner()).as_mut().and_then(|running| running.alive().then(|| running.json()));
    let profile = profile_dir(&shared.config_dir);
    json!({
        "ok": true,
        "running": running,
        "profile": profile.display().to_string(),
        "owner": read_owner(&profile),
        "port": shared.http_addr.port(),
        "at": resolver_addr(shared.http_addr).ok().map(|at| at.to_string()),
        "default_executable": default_executable().map(|path| path.display().to_string()),
        "h3_hosts": offered_hosts(shared),
        "last": load_settings(&shared.config_dir),
        "updater_note": UPDATER_NOTE,
    })
}

/// Before a launch: what runs on the profile and is not this proxy's running browser. The
/// browser of another proxy that is still running is refused, unless `take_over`; anything
/// else — what a proxy that was killed left, what a browser this proxy launched before left
/// — is ended, and the launch says so. Ended rather than refused: it cannot work (it goes
/// to a proxy that is gone, or to this one without being its browser), and Chrome, started
/// beside it on the same profile, would hand its window to it and quit.
fn clear_profile(profile: &Path, shared: &Shared, take_over: bool, notes: &mut Vec<String>) -> Result<(), String> {
    let found = named(profile);
    if found.is_empty() {
        return Ok(());
    }
    let pids = || found.iter().map(|(pid, _)| format!("pid {pid}")).collect::<Vec<_>>().join(", ");
    let whose = match (other_owner(profile, shared), read_owner(profile)) {
        (Some(owner), _) if !take_over => {
            return Err(format!(
                "browser: the profile {} is in use: its browser ({}) was launched by {}, which still runs: quit it there, or take the profile over \
                 (`geist browser launch --take-over`), which ends that browser",
                profile.display(),
                pids(),
                who(&owner)
            ));
        }
        (Some(owner), _) => format!("launched by {}, taken over as asked", who(&owner)),
        (None, Some(owner)) if owner["instance"].as_str() == Some(shared.instance.as_str()) => "left by the browser this proxy launched before".to_string(),
        (None, Some(owner)) => format!("left by the proxy pid {}, which is gone", owner["proxy_pid"]),
        (None, None) => "launched by no proxy that is running".to_string(),
    };
    let ended = end_leftovers(profile, LEFTOVER_WAIT);
    // What was killed is gone in a moment.
    let deadline = Instant::now() + Duration::from_secs(1);
    while !named(profile).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    let said = ended.iter().map(|left| format!("pid {} ({})", left.pid, left.ended)).collect::<Vec<_>>().join(", ");
    notes.push(format!("a browser was running on the profile, {whose}: ended {said}"));
    match named(profile).as_slice() {
        [] => Ok(()),
        still => Err(format!("browser: the browser was not started: pid {} still runs on the profile {}", still.iter().map(|(pid, _)| pid.to_string()).collect::<Vec<_>>().join(", "), profile.display())),
    }
}

/// `launch`: `{"executable":null|PATH,"h3_hosts":null|[…],"h3_all":false,"url":null|URL,
/// "take_over":false}`.
fn launch(shared: &Arc<Shared>, asked: &Value) -> Result<Value, String> {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    {
        let mut slot = shared.browser.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(running) = slot.as_mut() {
            if running.alive() {
                return Err(format!("browser: one this proxy launched is running (pid {}): quit it first (`geist browser quit`)", running.pid));
            }
            *slot = None;
        }
    }
    // One port for TCP and UDP, the HTTP port's, on its loopback address: the resolver rule
    // sends both there.
    let at = resolver_addr(shared.http_addr)?;
    let executable = match asked["executable"].as_str().filter(|path| !path.is_empty()) {
        Some(path) => executable_of(Path::new(path)),
        None => default_executable().ok_or("browser: neither Google Chrome nor Chromium is in Applications: name the browser's program")?,
    };
    if !executable.is_file() {
        return Err(format!("browser: there is no program at {}", executable.display()));
    }
    // Before anything is done: another browser is refused here, not after the profile was
    // cleared for it.
    which_browser(&executable).map_err(|why| format!("browser: {why}"))?;
    let hosts = if asked["h3_all"] == true {
        // Forced onto QUIC with no fallback to TCP, a site the proxy does not read would
        // never load: its QUIC is not answered at the listener, and there is nowhere to pass
        // it on to (the port its URL named is not in its hello; only 443 could be guessed).
        let lists: Vec<&str> = [(!shared.passthrough.is_empty()).then_some("--passthrough"), (!shared.focus.is_empty()).then_some("--focus")].into_iter().flatten().collect();
        if !lists.is_empty() {
            return Err(format!(
                "browser: HTTP/3 everywhere cannot be launched beside {}: it forces every https site onto QUIC with no fallback to TCP, and a site the \
                 proxy does not read would not load (its QUIC is not answered at the --h3 listener, and the port its URL named is not known to pass it on \
                 to); launch in real behaviour, which falls back to TCP, or run the proxy without {}",
                lists.join(" and "),
                if lists.len() > 1 { "them" } else { "it" }
            ));
        }
        H3Hosts::All
    } else {
        match asked["h3_hosts"].as_array() {
            Some(list) => {
                let mut hosts = Vec::new();
                for host in list {
                    let given = host.as_str().unwrap_or_default();
                    let host = valid_host(given).ok_or_else(|| format!("browser: {given:?} is not a host name (letters, digits, dashes and dots)"))?;
                    if !hosts.contains(&host) {
                        hosts.push(host);
                    }
                }
                if hosts.len() > MAX_HOSTS {
                    return Err(format!("browser: more than {MAX_HOSTS} hosts"));
                }
                H3Hosts::Listed(hosts)
            }
            None => H3Hosts::Listed(offered_hosts(shared)),
        }
    };
    let url = match asked["url"].as_str().map(str::trim).filter(|url| !url.is_empty()) {
        None => START_URL.to_string(),
        Some(url) if (url.starts_with("http://") || url.starts_with("https://") || url == START_URL) && !url.chars().any(|c| c.is_whitespace() || c.is_control()) => url.to_string(),
        Some(url) => return Err(format!("browser: {url:?} is not a page to open (http://…, https://… or about:blank)")),
    };
    let mut notes = Vec::new();
    let profile = profile_dir(&shared.config_dir);
    clear_profile(&profile, shared, asked["take_over"] == true, &mut notes)?;
    // The `--h3` listener, on the same port: switched on when the proxy has none.
    let quic = shared.quic.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|quic| quic.listen_addr());
    match quic {
        Some(addr) if addr == std::net::SocketAddr::V4(at) => {}
        Some(addr) => return Err(format!("browser: the --h3 listener is on {addr} and the browser is sent to {at}: a launched browser sends TCP and UDP to one address and port (start the proxy with `--h3` and no address)")),
        None => {
            let at = std::net::SocketAddr::V4(at);
            let socket = std::net::UdpSocket::bind(at).map_err(|e| format!("browser: the --h3 listener cannot listen on {at} (UDP): {e}"))?;
            let side = crate::quic::QuicSide::of(shared).ok_or("browser: the proxy is stopping")?;
            side.listen(socket).map_err(|e| format!("browser: the --h3 listener: {e}"))?;
            notes.push(format!("the --h3 listener was switched on: {at} (UDP), beside the HTTP port"));
        }
    }
    let launch = Launch { executable, config_dir: shared.config_dir.clone(), at, pin: shared.ca.spki_pin(), hosts, url };
    let mut running = start(&launch).map_err(|e| format!("browser: {e}"))?;
    running.since = crate::render::index_time(shared.session.now());
    save_settings(&shared.config_dir, &running);
    // The updater is Google Chrome's (any channel); Chromium and Chrome for Testing have none.
    if running.browser.starts_with("Google Chrome") {
        notes.push(UPDATER_NOTE.to_string());
    }
    let mut reply = running.json();
    reply["ok"] = true.into();
    reply["args"] = json!(running.args);
    reply["said"] = running.hosts.said().into();
    reply["h3"] = at.to_string().into();
    reply["notes"] = json!(notes);
    write_owner(&running.profile, shared, &running);
    *shared.browser.lock().unwrap_or_else(|e| e.into_inner()) = Some(running);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "/tmp/geist test/config";
    const PROFILE: &str = "/tmp/geist test/config/browser-profile";
    /// The user's own Google Chrome directory, where macOS keeps it, in a home of the tests' own.
    const USERS_CHROME: &str = "/tmp/geist test/home/Library/Application Support/Google/Chrome";
    const PIN: &str = "qYVEz2yfwSf1Y0Gh+2hHrhW8sLSyVNkK2HR0E1NPgCg=";

    fn launch(hosts: H3Hosts) -> Launch {
        Launch { executable: "/nowhere/Fake Browser".into(), config_dir: CONFIG.into(), at: "127.0.0.1:9999".parse().unwrap(), pin: PIN.into(), hosts, url: START_URL.into() }
    }

    /// The command line is the flag set the stage 6 findings recommend, in their order,
    /// with the crash handler's database in the profile.
    #[test]
    fn the_command_line_is_the_recipe_of_the_finding() {
        let line = command_line(&launch(H3Hosts::Listed(vec!["video.example.com".into(), "www.example.org".into()])));
        assert_eq!(line.env, [("BREAKPAD_DUMP_LOCATION".to_string(), format!("{PROFILE}/Crashpad"))]);
        let expected = [
            format!("--user-data-dir={PROFILE}"),
            "--host-resolver-rules=MAP * 127.0.0.1:9999, EXCLUDE localhost".to_string(),
            format!("--ignore-certificate-errors-spki-list={PIN}"),
            "--origin-to-force-quic-on=video.example.com:1,www.example.org:1".to_string(),
            "--no-proxy-server".to_string(),
            "--test-type".to_string(),
            "--use-mock-keychain".to_string(),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-background-networking".to_string(),
            "--disable-component-update".to_string(),
            "--disable-sync".to_string(),
            "--disable-default-apps".to_string(),
            "--metrics-recording-only".to_string(),
            "--disable-domain-reliability".to_string(),
            "--disable-client-side-phishing-detection".to_string(),
            "--disable-breakpad".to_string(),
            "--no-pings".to_string(),
            "--disable-search-engine-choice-screen".to_string(),
            "--disable-component-extensions-with-background-pages".to_string(),
            "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater,AutofillServerCommunication,PrivacySandboxSettings4".to_string(),
            "about:blank".to_string(),
        ];
        assert_eq!(line.args, expected);
        assert_eq!(check(&line, Path::new(CONFIG)), Ok(()));

        // HTTP/3 everywhere; and with no host listed, no QUIC at all (no flag).
        let all = command_line(&launch(H3Hosts::All));
        assert_eq!(all.args.iter().filter(|arg| arg.starts_with("--origin-to-force-quic-on")).collect::<Vec<_>>(), ["--origin-to-force-quic-on=*"]);
        let none = command_line(&launch(H3Hosts::Listed(Vec::new())));
        assert!(!none.args.iter().any(|arg| arg.starts_with("--origin-to-force-quic-on")), "{:?}", none.args);
        assert_eq!(check(&none, Path::new(CONFIG)), Ok(()));
        let page = command_line(&Launch { url: "https://example.org/start".into(), ..launch(H3Hosts::All) });
        assert_eq!(page.args.last().map(String::as_str), Some("https://example.org/start"));
    }

    /// The launcher's guard: what would let a launched browser touch the user's own
    /// Chrome (its Crashpad directory, its profile, its keychain) or lose its QUIC is
    /// refused, whatever the spelling (`-x` is a switch to Chromium as well as `--x`).
    #[test]
    fn the_launcher_refuses_a_command_line_without_breakpad_or_that_could_touch_another_profile() {
        let config = Path::new(CONFIG);
        let good = command_line(&launch(H3Hosts::All));
        let refused = |what: &str, change: &dyn Fn(&mut CommandLine), says: &str| {
            let mut line = good.clone();
            change(&mut line);
            let why = check(&line, config).expect_err(what);
            assert!(why.contains(says), "{what}: {why}");
        };
        refused("no BREAKPAD_DUMP_LOCATION", &|line| line.env.clear(), "BREAKPAD_DUMP_LOCATION");
        refused("the user's own Crashpad", &|line| line.env[0].1 = format!("{USERS_CHROME}/Crashpad"), "BREAKPAD_DUMP_LOCATION");
        refused("out of the profile by ..", &|line| line.env[0].1 = format!("{PROFILE}/../../Crashpad"), "BREAKPAD_DUMP_LOCATION");
        refused("said twice", &|line| line.env.push(("BREAKPAD_DUMP_LOCATION".into(), format!("{PROFILE}/Crashpad"))), "BREAKPAD_DUMP_LOCATION");
        refused("no profile", &|line| line.args.retain(|arg| !arg.starts_with("--user-data-dir")), "user-data-dir");
        refused("a second profile, one dash", &|line| line.args.push(format!("-user-data-dir={USERS_CHROME}")), "user-data-dir");
        refused("another profile", &|line| line.args[0] = format!("--user-data-dir={USERS_CHROME}"), "user-data-dir");
        refused("no mock keychain", &|line| line.args.retain(|arg| arg != "--use-mock-keychain"), "use-mock-keychain");
        refused("a proxy may be used", &|line| line.args.retain(|arg| arg != "--no-proxy-server"), "no-proxy-server");
        refused("a proxy is named", &|line| line.args.push("--proxy-server=http://127.0.0.1:9999".into()), "proxy-server");
        refused("hosts resolved elsewhere", &|line| line.args[1] = "--host-resolver-rules=MAP * 10.0.0.1:9999".into(), "host-resolver-rules");
        refused("two rules", &|line| line.args.push("--host-resolver-rules=MAP * 10.0.0.1".into()), "host-resolver-rules");
        refused("no pin", &|line| line.args.retain(|arg| !arg.starts_with("--ignore-certificate-errors-spki-list")), "ignore-certificate-errors-spki-list");
        refused("the end of the switches", &|line| line.args.insert(3, "--".into()), "--");
        refused("a page that is a switch", &|line| *line.args.last_mut().unwrap() = "--remote-debugging-port=9222".into(), "remote-debugging-port");
    }

    /// The browser is sent to the HTTP port's own loopback address (all addresses: to
    /// 127.0.0.1); a port on no loopback address of IPv4 is refused, and the guard takes any
    /// address of 127.0.0.0/8 and nothing else.
    #[test]
    fn the_browser_is_sent_to_the_http_ports_own_loopback_address() {
        let to = |http: &str| resolver_addr(http.parse().unwrap()).map(|at| at.to_string());
        assert_eq!(to("127.0.0.1:9999").as_deref(), Ok("127.0.0.1:9999"));
        assert_eq!(to("127.0.0.2:8080").as_deref(), Ok("127.0.0.2:8080"));
        assert_eq!(to("127.1.2.3:8080").as_deref(), Ok("127.1.2.3:8080"));
        assert_eq!(to("0.0.0.0:9999").as_deref(), Ok("127.0.0.1:9999"));
        for elsewhere in ["192.0.2.7:9999", "[::1]:9999", "[::]:9999", "10.0.0.1:9999"] {
            let why = to(elsewhere).expect_err(elsewhere);
            assert!(why.contains(elsewhere) && why.contains("127.0.0.0/8"), "{elsewhere}: {why}");
        }
        let line = command_line(&Launch { at: "127.0.0.2:8080".parse().unwrap(), ..launch(H3Hosts::All) });
        assert!(line.args.contains(&"--host-resolver-rules=MAP * 127.0.0.2:8080, EXCLUDE localhost".to_string()), "{:?}", line.args);
        assert_eq!(check(&line, Path::new(CONFIG)), Ok(()));
        let mut away = line.clone();
        away.args[1] = "--host-resolver-rules=MAP * 128.0.0.2:8080, EXCLUDE localhost".to_string();
        assert!(check(&away, Path::new(CONFIG)).is_err());
        away.args[1] = "--host-resolver-rules=MAP * 127.0.0.2.example:8080, EXCLUDE localhost".to_string();
        assert!(check(&away, Path::new(CONFIG)).is_err());
    }

    #[test]
    fn hosts_are_names_and_alt_svc_says_whether_h3_is_offered() {
        assert_eq!(valid_host("Video.Example.COM").as_deref(), Some("video.example.com"));
        assert_eq!(valid_host(" a.b-c.example ").as_deref(), Some("a.b-c.example"));
        assert_eq!(valid_host("192.0.2.7").as_deref(), Some("192.0.2.7"));
        for wrong in ["", "*", "a,b", "a:1", "a b", "[::1]", "-x.example", "a/b", "a..b", ".a", &"a".repeat(254)] {
            assert_eq!(valid_host(wrong), None, "{wrong:?}");
        }
        assert!(offers_h3(b"h3=\":443\"; ma=86400"));
        assert!(offers_h3(b"h2=\":443\"; ma=2592000,h3=\":443\"; ma=2592000"));
        assert!(offers_h3(b"h3-29=\":443\"; ma=86400, h3=\":8443\""));
        assert!(!offers_h3(b"h3-29=\":443\", h2=\":443\""));
        assert!(!offers_h3(b"clear"));
        assert!(!offers_h3(b"h33=\":443\""));
    }

    #[test]
    fn an_app_bundle_names_its_program() {
        assert_eq!(executable_of(Path::new("/Applications/Google Chrome.app")), Path::new("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"));
        assert_eq!(executable_of(Path::new("/Applications/Chromium.app/")), Path::new("/Applications/Chromium.app/Contents/MacOS/Chromium"));
        assert_eq!(executable_of(Path::new("/opt/chromium/chrome")), Path::new("/opt/chromium/chrome"));
        assert!(is_google_chrome(Path::new("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")));
        assert!(!is_google_chrome(Path::new("/Applications/Chromium.app/Contents/MacOS/Chromium")));
    }

    /// A leftover is a process whose arguments name the profile as its own: a helper's
    /// `--user-data-dir`, the crash handler's `--database`. A program that merely mentions
    /// the path (a `tail` of a file in it) is nobody's to end, nor is another profile.
    #[test]
    fn leftovers_are_told_by_the_profile_named_as_theirs() {
        let profile = "/p q/browser-profile";
        assert!(ours("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper --type=renderer --user-data-dir=/p q/browser-profile --lang=en", profile));
        assert!(ours("chrome_crashpad_handler --monitor-self-annotation=ptype=crashpad-handler --database=/p q/browser-profile/Crashpad --url=x", profile));
        assert!(ours("helper --user-data-dir=/p q/browser-profile", profile));
        assert!(!ours("tail -f /p q/browser-profile/geist-launch.log", profile));
        assert!(!ours("helper --user-data-dir=/p q/browser-profile2 --x", profile));
        assert!(!ours("helper --user-data-dir=/p q/browser-profile-other", profile));
    }
}
