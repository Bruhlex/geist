//! "Open a browser through the proxy…" (stage 6, task 6), against a proxy of the window's own
//! on loopback in a temporary directory. **No real browser is started here**: the browser
//! is a fake, a shell script that writes down how it was started and waits for SIGTERM (a
//! minute at most).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rune::TextEdit;
use serde_json::json;
use geist_core::upstream::UpstreamConfig;
use geist_core::{Config, Control, Limits, LocalTargets, Probe, Proxy};

use crate::actions::Launched;
use crate::browser_ui::BrowserSheet;
use crate::demo;
use crate::window::{Origin, WinState};

/// The fake browser, a fake `Chromium.app` in a directory of its own under `root`; what its
/// program writes is beside it.
fn fake_browser(root: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let app = root.join("fake browser").join("Chromium.app");
    let dir = app.join("Contents").join("MacOS");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        app.join("Contents").join("Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n<key>CFBundleExecutable</key>\n<string>Chromium</string>\n\
         <key>CFBundleIdentifier</key>\n<string>org.chromium.Chromium</string>\n</dict>\n</plist>\n",
    )
    .unwrap();
    let script = dir.join("Chromium");
    std::fs::write(
        &script,
        "#!/bin/sh\nhere=$(cd \"$(dirname \"$0\")\" && pwd)\ntrap 'echo term > \"$here/term\"; exit 0' TERM\necho $$ > \"$here/pid\"\n\
         printf '%s\\n' \"$@\" > \"$here/argv.tmp\" && mv \"$here/argv.tmp\" \"$here/argv\"\ni=0\nwhile [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    script
}

fn written_by(script: &Path, name: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = std::fs::read_to_string(script.with_file_name(name)) {
            return text;
        }
        assert!(Instant::now() < deadline, "the fake browser never wrote {name}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn pump_until(s: &mut WinState, what: &str, done: impl Fn(&WinState) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done(s) {
        s.pump();
        assert!(Instant::now() < deadline, "waited in vain for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The window with a proxy of its own: loopback, a free port, everything in `tmp`.
fn with_own_proxy(tmp: &tempfile::TempDir) -> (WinState, PathBuf) {
    let read_only = tmp.path().join("read-only");
    demo::canned(&read_only).unwrap();
    let mut s = WinState::of_session(&read_only).unwrap();
    let dir = tmp.path().join("own");
    let at = dir.clone();
    let socket = tmp.path().join("own.sock");
    s.launcher = Some(std::sync::Arc::new(move || {
        std::fs::create_dir_all(&at)?;
        let cfg = Config {
            listen: "127.0.0.1:0".parse().map_err(std::io::Error::other)?,
            socks: None,
            ca_dir: at.join("ca"),
            session_dir: at.join("session"),
            upstream: UpstreamConfig::default(),
            passthrough: Vec::new(),
            focus: Vec::new(),
            probe: Probe::Off,
            control: Control::At(socket.clone()),
            limits: Limits::default(),
            local_targets: LocalTargets::default(),
            api: None,
            bridge: None,
            rules: None,
            breakpoint_timeout: None,
            wireguard: None,
            quic: geist_core::QuicConfig::default(),
            auto_save: Default::default(),
            mirror: None,
            reverse: Vec::new(),
            forward: Vec::new(),
            allow: Vec::new(),
        };
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let running = runtime.block_on(Proxy::start(cfg))?;
        Ok(Launched::Own(running, runtime))
    }));
    s.start_proxy();
    pump_until(&mut s, "the window's own proxy", |s| s.status.origin == Origin::Own);
    (s, dir)
}

/// The sheet asks the proxy what a launch would take (the profile, real behaviour as the
/// mode), launches the browser with the hosts typed, says it runs, and quitting the window
/// ends the browser the window started.
#[test]
fn the_sheet_launches_a_browser_through_the_proxy_and_the_windows_quit_ends_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, dir) = with_own_proxy(&tmp);
    let script = fake_browser(tmp.path());
    s.menu = true;
    s.open_browser();
    assert!(!s.menu);
    pump_until(&mut s, "what the proxy says", |s| s.browser.sheet.as_ref().is_some_and(|sheet| sheet.read));
    let sheet = s.browser.sheet.as_mut().unwrap();
    assert!(!sheet.all, "real behaviour is what a launch is unless HTTP/3 everywhere is chosen");
    assert_eq!(sheet.profile, dir.join("ca").join("browser-profile").display().to_string());
    sheet.executable = TextEdit::new(script.to_str().unwrap());
    sheet.hosts = TextEdit::new("Video.Example.com, www.example.org\nmedia.example.net");
    s.launch_browser();
    pump_until(&mut s, "the launch", |s| s.browser.sheet.as_ref().is_some_and(|sheet| !sheet.busy));
    let sheet = s.browser.sheet.as_ref().unwrap();
    assert!(sheet.error.is_empty(), "{}", sheet.error);
    let argv = written_by(&script, "argv");
    assert!(argv.lines().any(|arg| arg == "--origin-to-force-quic-on=video.example.com:1,www.example.org:1,media.example.net:1"), "{argv}");
    let pid: u64 = written_by(&script, "pid").trim().parse().unwrap();
    pump_until(&mut s, "the sheet to say it runs", |s| s.browser.sheet.as_ref().and_then(|sheet| sheet.running.as_ref()).is_some_and(|running| running.pid == pid));
    assert!(s.browser.started);
    assert!(s.status.notice.contains(&format!("pid {pid}")), "{}", s.status.notice);

    let said = s.quit(Duration::from_secs(5));
    assert!(said.iter().any(|line| line.contains("browser") && line.contains(&format!("pid {pid}"))), "{said:?}");
    assert_eq!(written_by(&script, "term"), "term\n");
}

/// The sheet says each mode as the proxy will have it: the hosts typed (commas, spaces or
/// lines between them) for real behaviour, `*` for HTTP/3 everywhere; what is no host is
/// refused before anything is asked; with no browser named, the proxy's own choice.
#[test]
fn the_sheet_asks_for_the_mode_and_hosts_chosen_and_refuses_what_is_no_host() {
    let mut sheet = BrowserSheet { executable: TextEdit::new("/Applications/Chromium.app"), hosts: TextEdit::new("a.example, B.example\nc.example "), ..BrowserSheet::default() };
    assert_eq!(
        sheet.command(),
        Ok(json!({"cmd": "browser", "op": "launch", "executable": "/Applications/Chromium.app", "h3_hosts": ["a.example", "b.example", "c.example"], "h3_all": false, "url": null}))
    );
    sheet.all = true;
    sheet.url = TextEdit::new(" https://a.example/start ");
    assert_eq!(sheet.command(), Ok(json!({"cmd": "browser", "op": "launch", "executable": "/Applications/Chromium.app", "h3_hosts": null, "h3_all": true, "url": "https://a.example/start"})));
    sheet.all = false;
    sheet.executable = TextEdit::new("  ");
    sheet.hosts = TextEdit::new("");
    assert_eq!(sheet.command().unwrap()["executable"], serde_json::Value::Null);
    assert_eq!(sheet.command().unwrap()["h3_hosts"], json!([]));
    sheet.hosts = TextEdit::new("a.example, a.example:443");
    assert!(sheet.command().unwrap_err().contains("a.example:443"));
}

/// Without a proxy there is nothing to launch through: the sheet says so and asks nothing.
#[test]
fn without_a_proxy_the_sheet_says_there_is_none() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned(&dir).unwrap();
    let mut s = WinState::of_session(&dir).unwrap();
    s.open_browser();
    let sheet = s.browser.sheet.as_ref().unwrap();
    assert!(sheet.read && sheet.error.contains("no proxy"), "{}", sheet.error);
    s.launch_browser();
    assert!(!s.browser.sheet.as_ref().unwrap().busy);
}
