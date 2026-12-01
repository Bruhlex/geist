//! The browser the proxy launches (stage 6, task 6), and the proxy port taking what such a
//! browser sends without `CONNECT`.
//!
//! **No real browser is started here.** The "browser" is a fake: a shell script in the
//! test's temporary directory that writes down its arguments and its environment, and then
//! waits until it is sent SIGTERM (for a minute at most, so that nothing outlives a failed
//! test). Its sites are test sites on loopback; nothing leaves the machine.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use common::*;
use geist_core::control;

/// The fake browser: an app bundle (`Chromium.app` unless asked otherwise) whose program is
/// the script below, and what that writes beside itself.
struct Fake {
    dir: PathBuf,
    script: PathBuf,
    /// The bundle: `<root>/fake browser/<name>.app`.
    app: PathBuf,
}

/// An app bundle's `Info.plist`, with the identifier and program name given.
fn info_plist(identifier: &str, program: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n<key>CFBundleExecutable</key>\n<string>{program}</string>\n<key>CFBundleIdentifier</key>\n<string>{identifier}</string>\n</dict>\n</plist>\n"
    )
}

const SCRIPT: &str = r#"#!/bin/sh
# A fake browser for the tests: no window, no network. It writes down how it was started
# and stays until SIGTERM, for a minute at most.
here=$(cd "$(dirname "$0")" && pwd)
trap 'echo term > "$here/term"; exit 0' TERM
env > "$here/env"
echo $$ > "$here/pid"
profile=""
for arg in "$@"; do
  case "$arg" in --user-data-dir=*) profile="${arg#--user-data-dir=}";; esac
done
if [ -f "$here/with-helper" ]; then
  # A helper that names the profile as its own and stays when the browser goes.
  sh -c 'trap "echo term > \"$0\"; exit 0" TERM; i=0; while [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done' "$here/helper-term" "--user-data-dir=$profile" &
  echo $! > "$here/helper"
fi
printf '%s\n' "$@" > "$here/argv.tmp" && mv "$here/argv.tmp" "$here/argv"
i=0
while [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done
"#;

impl Fake {
    /// A fake Chromium.
    fn new(root: &Path, with_helper: bool) -> Fake {
        Fake::bundle(root, "Chromium", "org.chromium.Chromium", with_helper)
    }

    /// A fake app `<name>.app` whose bundle says it is `identifier`.
    fn bundle(root: &Path, name: &str, identifier: &str, with_helper: bool) -> Fake {
        let app = root.join("fake browser").join(format!("{name}.app"));
        let dir = app.join("Contents").join("MacOS");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(app.join("Contents").join("Info.plist"), info_plist(identifier, name)).unwrap();
        let script = dir.join(name);
        std::fs::write(&script, SCRIPT).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        if with_helper {
            std::fs::write(dir.join("with-helper"), "").unwrap();
        }
        Fake { dir, script, app }
    }

    fn file(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.join(name)).ok()
    }

    /// Its arguments, once it has written them (ten seconds at most).
    async fn argv(&self) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(argv) = self.file("argv") {
                return argv.lines().map(str::to_string).collect();
            }
            assert!(Instant::now() < deadline, "the fake browser never wrote its arguments");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn env(&self, name: &str) -> Vec<String> {
        let prefix = format!("{name}=");
        self.file("env").unwrap_or_default().lines().filter_map(|line| line.strip_prefix(&prefix)).map(str::to_string).collect()
    }

    fn pid(&self, name: &str) -> Option<u32> {
        self.file(name)?.trim().parse().ok()
    }
}

/// Whether a process is there (it may be a zombie nobody has waited for yet: that is gone).
fn alive(pid: u32) -> bool {
    std::process::Command::new("/bin/ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().is_ok_and(|out| {
        let stat = String::from_utf8_lossy(&out.stdout);
        out.status.success() && !stat.trim().is_empty() && !stat.trim().starts_with('Z')
    })
}

async fn gone(pid: u32) -> bool {
    for _ in 0..100 {
        if !alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

impl Drop for Fake {
    /// Whatever a failed test left of the fake is ended (it ends by itself within a minute).
    fn drop(&mut self) {
        for name in ["pid", "helper"] {
            if let Some(pid) = self.pid(name) {
                let _ = std::process::Command::new("/bin/kill").args(["-9", &pid.to_string()]).output();
            }
        }
    }
}

/// A proxy with a control socket, its configuration in the test's directory.
async fn proxy(configure: impl FnOnce(&mut geist_core::Config)) -> TestProxy {
    start_proxy(|cfg| {
        cfg.control = geist_core::Control::At(cfg.session_dir.with_file_name("c.sock"));
        configure(cfg);
    })
    .await
}

impl BrowserAt for TestProxy {
    fn control(&self) -> PathBuf {
        self.tmp.path().join("c.sock")
    }
}

trait BrowserAt {
    fn control(&self) -> PathBuf;

    fn ask(&self, command: Value) -> Value {
        control::request_json_within(&self.control(), &command, Some(Duration::from_secs(20))).unwrap()
    }
}

/// The DER inside the first PEM block of `pem` labelled `label`.
fn pem_der(pem: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let body = pem.split(&begin).nth(1).and_then(|rest| rest.split("-----END").next()).unwrap_or_else(|| panic!("no {label} in {pem}"));
    base64::engine::general_purpose::STANDARD.decode(body.split_whitespace().collect::<String>()).unwrap()
}

/// One DER element at `at`: its tag, where its content begins, and where it ends.
fn der_element(der: &[u8], at: usize) -> (u8, usize, usize) {
    let tag = der[at];
    let first = der[at + 1];
    let (len, header) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        (der[at + 2..at + 2 + n].iter().fold(0usize, |len, b| len << 8 | usize::from(*b)), 2 + n)
    };
    (tag, at + header, at + header + len)
}

/// The SubjectPublicKeyInfo of a certificate, found by a walk of the tests' own through its
/// DER (RFC 5280 4.1): the seventh element of the TBSCertificate, the sixth without the
/// explicit version.
fn spki_by_walk(cert: &[u8]) -> Vec<u8> {
    let (_, cert_body, _) = der_element(cert, 0);
    let (tag, tbs_body, tbs_end) = der_element(cert, cert_body);
    assert_eq!(tag, 0x30);
    let mut at = tbs_body;
    let mut elements = Vec::new();
    while at < tbs_end {
        let (tag, _, end) = der_element(cert, at);
        elements.push((tag, at, end));
        at = end;
    }
    let skip = usize::from(elements[0].0 == 0xa0);
    let (tag, from, to) = elements[skip + 5];
    assert_eq!(tag, 0x30, "the SubjectPublicKeyInfo is a SEQUENCE");
    cert[from..to].to_vec()
}

/// The base64 SHA-256 of the CA's SubjectPublicKeyInfo, worked out here without the
/// proxy's way of reading certificates: by a DER walk of the tests' own and, when the
/// machine has `openssl`, by what `openssl x509 -pubkey` takes out of `ca.pem`. Every way
/// that could be taken must agree; their one answer is returned.
fn pin_of(ca_pem: &str) -> String {
    use sha2::Digest as _;
    let pin = |spki: &[u8]| base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(spki));
    let walked = pin(&spki_by_walk(&pem_der(ca_pem, "CERTIFICATE")));
    let by_openssl = std::process::Command::new("openssl")
        .args(["x509", "-pubkey", "-noout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()
        .and_then(|mut child| {
            use std::io::Write as _;
            child.stdin.take()?.write_all(ca_pem.as_bytes()).ok()?;
            let out = child.wait_with_output().ok()?;
            out.status.success().then(|| pin(&pem_der(&String::from_utf8_lossy(&out.stdout), "PUBLIC KEY")))
        });
    if let Some(by_openssl) = by_openssl {
        assert_eq!(walked, by_openssl, "the DER walk and openssl found different keys");
    }
    walked
}

/// A launch with the recipe of the stage 6 findings: the resolver rule to the proxy's port,
/// the CA's pin, QUIC allowed for the hosts asked for, no proxy, the profile in the
/// configuration directory (0700), the crash handler's database in the profile, and the
/// `--h3` listener switched on at the same port. Then `quit` sends SIGTERM to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_launched_browser_gets_the_recipe_and_quits_on_sigterm() {
    let proxy = proxy(|_| {}).await;
    let fake = Fake::new(proxy.tmp.path(), false);
    let port = proxy.addr.port();
    assert_eq!(proxy.running().h3_addr(), None);

    let reply = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script, "h3_hosts": ["Video.Example.com", "www.example.org"]}));
    assert_eq!(reply["ok"], true, "{reply}");
    let argv = fake.argv().await;
    let profile = proxy.tmp.path().join("ca").join("browser-profile");
    let has = |arg: &str| argv.iter().filter(|have| *have == arg).count() == 1;
    assert!(has(&format!("--user-data-dir={}", profile.display())), "{argv:#?}");
    assert!(has(&format!("--host-resolver-rules=MAP * 127.0.0.1:{port}, EXCLUDE localhost")), "{argv:#?}");
    assert!(has(&format!("--ignore-certificate-errors-spki-list={}", pin_of(&proxy.ca_pem()))), "{argv:#?}");
    assert!(has("--origin-to-force-quic-on=video.example.com:1,www.example.org:1"), "{argv:#?}");
    for flag in ["--no-proxy-server", "--test-type", "--use-mock-keychain", "--no-first-run", "--no-default-browser-check", "--disable-background-networking"] {
        assert!(has(flag), "{flag}: {argv:#?}");
    }
    assert_eq!(argv.last().map(String::as_str), Some("about:blank"));
    assert_eq!(fake.env("BREAKPAD_DUMP_LOCATION"), [profile.join("Crashpad").display().to_string()]);
    assert_eq!(std::fs::metadata(&profile).unwrap().permissions().mode() & 0o777, 0o700);
    // One port for TCP and UDP: the HTTP proxy port's number, on loopback.
    assert_eq!(proxy.running().h3_addr(), Some(format!("127.0.0.1:{port}").parse().unwrap()));
    let pid = fake.pid("pid").unwrap();
    assert_eq!(reply["pid"], pid);

    let status = proxy.ask(json!({"cmd": "browser", "op": "status"}));
    assert_eq!(status["running"]["pid"], pid, "{status}");
    assert_eq!(status["running"]["mode"], "hosts", "{status}");
    assert_eq!(status["running"]["hosts"], json!(["video.example.com", "www.example.org"]), "{status}");
    assert_eq!(status["profile"], profile.display().to_string(), "{status}");
    assert_eq!((status["at"].as_str(), reply["h3"].as_str()), (Some(format!("127.0.0.1:{port}").as_str()), Some(format!("127.0.0.1:{port}").as_str())), "{status}");
    assert_eq!((reply["browser"].as_str(), status["running"]["browser"].as_str()), (Some("Chromium"), Some("Chromium")), "{reply}");
    // One at a time.
    let again = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}));
    assert_eq!(again["ok"], false, "{again}");
    assert!(again["error"].as_str().unwrap().contains(&format!("pid {pid}")), "{again}");

    let quit = proxy.ask(json!({"cmd": "browser", "op": "quit"}));
    assert_eq!(quit["ok"], true, "{quit}");
    assert_eq!(quit["quit"]["pid"], pid, "{quit}");
    assert!(quit["quit"]["how"].as_str().unwrap().contains("SIGTERM"), "{quit}");
    assert_eq!(fake.file("term").as_deref(), Some("term\n"), "it was sent SIGTERM");
    assert!(gone(pid).await);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "status"}))["running"], Value::Null);
}

/// "HTTP/3 everywhere" forces every https origin onto QUIC (`*`); a page to open with is
/// the last argument; what does not make a command line (a host that is no host, a page
/// that is a switch, a browser that is not there) is refused before anything starts.
#[tokio::test(flavor = "multi_thread")]
async fn http3_everywhere_forces_every_origin_and_what_is_not_a_launch_is_refused() {
    let proxy = proxy(|_| {}).await;
    let fake = Fake::new(proxy.tmp.path(), false);
    for (asked, says) in [
        (json!({"h3_hosts": ["a.example,b.example"]}), "a.example,b.example"),
        (json!({"url": "--remote-debugging-port=9222"}), "page"),
        (json!({"executable": proxy.tmp.path().join("no browser")}), "no browser"),
    ] {
        let mut command = json!({"cmd": "browser", "op": "launch", "executable": fake.script});
        command.as_object_mut().unwrap().extend(asked.as_object().unwrap().clone());
        let reply = proxy.ask(command);
        assert_eq!(reply["ok"], false, "{reply}");
        assert!(reply["error"].as_str().unwrap().contains(says), "{reply}");
        assert!(fake.file("argv").is_none(), "started for {asked}");
    }
    let reply = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script, "h3_all": true, "url": "https://video.example.com/watch"}));
    assert_eq!(reply["ok"], true, "{reply}");
    let argv = fake.argv().await;
    assert_eq!(argv.iter().filter(|arg| arg.starts_with("--origin-to-force-quic-on")).collect::<Vec<_>>(), ["--origin-to-force-quic-on=*"]);
    assert_eq!(argv.last().map(String::as_str), Some("https://video.example.com/watch"));
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "status"}))["running"]["mode"], "all");
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
    assert!(gone(fake.pid("pid").unwrap()).await);
}

/// Only Google Chrome, Chromium or Chrome for Testing is launched, as its bundle's
/// `CFBundleIdentifier` says: another browser (Safari, Firefox) would ignore the recipe,
/// open the user's own profile and still have the proxy port take it for its browser. On
/// macOS a browser is an app bundle: a program in none is refused too.
#[tokio::test(flavor = "multi_thread")]
async fn only_google_chrome_chromium_or_chrome_for_testing_is_launched() {
    let proxy = proxy(|_| {}).await;
    let others = tempfile::tempdir().unwrap();
    for (name, identifier) in [("Safari", "com.apple.Safari"), ("Firefox", "org.mozilla.firefox")] {
        let fake = Fake::bundle(&others.path().join(name), name, identifier, false);
        for executable in [&fake.app, &fake.script] {
            let reply = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": executable}));
            assert_eq!(reply["ok"], false, "{name} was launched: {reply}");
            let why = reply["error"].as_str().unwrap();
            assert!(why.contains(identifier) && why.contains("Google Chrome, Chromium or Chrome for Testing"), "{reply}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(fake.file("argv").is_none(), "{name} was started");
    }
    let bare = others.path().join("bare");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::write(bare.join("chrome"), SCRIPT).unwrap();
    std::fs::set_permissions(bare.join("chrome"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let reply = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": bare.join("chrome")}));
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(reply["error"].as_str().unwrap().contains("app bundle"), "{reply}");
    assert!(!bare.join("argv").exists(), "a program in no bundle was started");

    for (name, identifier) in [("Google Chrome for Testing", "com.google.chrome.for.testing"), ("Chromium", "org.chromium.Chromium"), ("Google Chrome", "com.google.Chrome")] {
        let fake = Fake::bundle(&others.path().join(name), name, identifier, false);
        let reply = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.app}));
        assert_eq!(reply["ok"], true, "{name}: {reply}");
        fake.argv().await;
        // The updater is Google Chrome's (not that of Chrome for Testing or Chromium).
        assert_eq!(reply["notes"].to_string().contains("updater"), identifier == "com.google.Chrome", "{name}: {reply}");
        assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
        assert!(gone(fake.pid("pid").unwrap()).await);
    }
}

/// HTTP/3 everywhere forces every https site onto QUIC, with no fallback to TCP; the QUIC of
/// a site the proxy does not read (`--passthrough`, or outside `--focus`) has nowhere to go
/// from the `--h3` listener (the port its URL named is not in its hello), so such a site
/// would never load. A launch in that mode is refused while the proxy has either list;
/// real behaviour (which falls back to TCP) is launched as ever.
#[tokio::test(flavor = "multi_thread")]
async fn http3_everywhere_is_refused_beside_sites_that_are_not_read() {
    for (list, configure) in [
        ("--passthrough", Box::new(|cfg: &mut geist_core::Config| cfg.passthrough = vec!["bank.example".into()]) as Box<dyn FnOnce(&mut geist_core::Config)>),
        ("--focus", Box::new(|cfg: &mut geist_core::Config| cfg.focus = vec!["video.example.com".into()])),
    ] {
        let proxy = proxy(configure).await;
        let fake = Fake::new(proxy.tmp.path(), false);
        let reply = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script, "h3_all": true}));
        assert_eq!(reply["ok"], false, "{list}: {reply}");
        let why = reply["error"].as_str().unwrap();
        assert!(why.contains(list) && why.contains("HTTP/3 everywhere"), "{list}: {reply}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(fake.file("argv").is_none(), "{list}: it was started");
        let reply = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script, "h3_hosts": ["video.example.com"]}));
        assert_eq!(reply["ok"], true, "{list}: {reply}");
        fake.argv().await;
        assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
    }
}

/// After the browser's own process has gone, what is left that names the profile as its
/// own (a helper, the crash handler) is ended too; a process that only mentions the path
/// is not touched.
#[tokio::test(flavor = "multi_thread")]
async fn leftovers_named_by_the_profile_are_ended_and_nothing_else() {
    let proxy = proxy(|_| {}).await;
    let fake = Fake::new(proxy.tmp.path(), true);
    let profile = proxy.tmp.path().join("ca").join("browser-profile");
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}))["ok"], true);
    fake.argv().await;
    let helper = fake.pid("helper").unwrap();
    // Somebody reading a file of the profile: named, but not as its own.
    let mut decoy = std::process::Command::new("/bin/sh").args(["-c", "sleep 30", "decoy", &profile.join("geist-launch.log").display().to_string()]).spawn().unwrap();

    let quit = proxy.ask(json!({"cmd": "browser", "op": "quit"}));
    assert_eq!(quit["ok"], true, "{quit}");
    let leftovers = quit["quit"]["leftovers"].as_array().unwrap();
    assert_eq!(leftovers.len(), 1, "{quit}");
    assert_eq!(leftovers[0]["pid"], helper, "{quit}");
    assert!(leftovers[0]["command"].as_str().unwrap().contains("--user-data-dir="), "{quit}");
    assert!(gone(helper).await, "the helper was left running");
    assert!(fake.file("helper-term").is_some(), "the helper was sent SIGTERM first");
    assert!(alive(decoy.id()), "a process that only mentions the profile was signalled");
    let _ = decoy.kill();
    let _ = decoy.wait();
}

/// A proxy that stops quits the browser it launched: the browser cannot reach anything
/// without it.
#[tokio::test(flavor = "multi_thread")]
async fn stopping_the_proxy_quits_the_browser() {
    let mut proxy = proxy(|_| {}).await;
    let fake = Fake::new(proxy.tmp.path(), false);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}))["ok"], true);
    fake.argv().await;
    let pid = fake.pid("pid").unwrap();
    proxy.running.take().unwrap().stop().await;
    assert_eq!(fake.file("term").as_deref(), Some("term\n"));
    assert!(gone(pid).await);
}

/// Starts `fake` by hand as a browser on `profile` would run: what a proxy that is gone
/// (killed) leaves behind.
fn left_behind(fake: &Fake, profile: &Path) -> std::process::Child {
    std::fs::create_dir_all(profile).unwrap();
    std::process::Command::new(&fake.script).arg(format!("--user-data-dir={}", profile.display())).arg("about:blank").spawn().unwrap()
}

/// A browser on the profile that no proxy that is still there launched (its proxy was
/// killed: a lock naming a process that is gone and a control socket nobody answers) is
/// ended before a launch, and the launch says so. Without that the new browser would hand
/// its window to the old one and quit (Chrome's own singleton), and the old one goes to a
/// proxy that is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_left_by_a_proxy_that_is_gone_is_ended_before_a_launch() {
    let proxy = proxy(|_| {}).await;
    let profile = proxy.tmp.path().join("ca").join("browser-profile");
    let old_root = tempfile::tempdir().unwrap();
    let old = Fake::new(old_root.path(), false);
    let mut old_child = left_behind(&old, &profile);
    old.argv().await;
    let old_pid = old.pid("pid").unwrap();
    // The lock of a proxy that was killed: its process is gone, its socket answers nobody.
    let mut dead = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    dead.wait().unwrap();
    std::fs::write(
        profile.join(geist_core::browser::OWNER_FILE),
        json!({"proxy_pid": dead.id(), "instance": "a proxy that was killed", "control": proxy.tmp.path().join("gone.sock"), "http": "127.0.0.1:1", "browser_pid": old_pid}).to_string(),
    )
    .unwrap();

    let fake = Fake::new(proxy.tmp.path(), false);
    let reply = proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}));
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(gone(old_pid).await, "the browser left behind still runs beside the new one");
    let _ = old_child.wait();
    assert_eq!(old.file("term").as_deref(), Some("term\n"), "it was not sent SIGTERM first");
    let notes = reply["notes"].to_string();
    assert!(notes.contains(&format!("pid {old_pid}")) && notes.contains("ended"), "the launch did not say so: {reply}");
    fake.argv().await;
    // The lock is this proxy's now.
    let owner: Value = serde_json::from_slice(&std::fs::read(profile.join(geist_core::browser::OWNER_FILE)).unwrap()).unwrap();
    assert_eq!((owner["proxy_pid"].as_u64(), owner["browser_pid"].as_u64()), (Some(u64::from(std::process::id())), Some(u64::from(fake.pid("pid").unwrap()))), "{owner}");
    assert_eq!(owner["control"], proxy.control().display().to_string(), "{owner}");
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "status"}))["owner"], owner);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
    assert!(!profile.join(geist_core::browser::OWNER_FILE).exists(), "the lock outlived the quit");
}

/// Two proxies that share a configuration directory share the profile: the second one
/// neither launches beside the first one's browser nor ends it on `quit`; it takes the
/// profile over only when asked to (`take_over`), and then the first one leaves the new
/// browser alone.
#[tokio::test(flavor = "multi_thread")]
async fn two_proxies_on_one_profile_do_not_take_each_others_browser() {
    let first = proxy(|_| {}).await;
    let config = first.tmp.path().join("ca");
    let second = proxy(|cfg| cfg.ca_dir = config.clone()).await;
    let (fake_a, fake_b) = (Fake::new(first.tmp.path(), false), Fake::new(second.tmp.path(), false));
    assert_eq!(first.ask(json!({"cmd": "browser", "op": "launch", "executable": fake_a.script}))["ok"], true);
    fake_a.argv().await;
    let pid_a = fake_a.pid("pid").unwrap();

    // The second proxy refuses to launch beside it, and says whose it is.
    let refused = second.ask(json!({"cmd": "browser", "op": "launch", "executable": fake_b.script}));
    assert_eq!(refused["ok"], false, "{refused}");
    let why = refused["error"].as_str().unwrap();
    assert!(why.contains(&first.control().display().to_string()) && why.contains("take"), "{refused}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fake_b.file("argv").is_none(), "a second browser was started on the profile");
    // Nor does its `quit` end the first one's browser.
    let quit = second.ask(json!({"cmd": "browser", "op": "quit"}));
    assert_eq!(quit["ok"], false, "{quit}");
    assert!(quit["error"].as_str().unwrap().contains(&first.control().display().to_string()), "{quit}");
    assert!(alive(pid_a), "the second proxy's quit ended the first one's browser");
    assert!(fake_a.file("term").is_none());

    // Asked to take it over, it ends the first one's browser and launches its own.
    let taken = second.ask(json!({"cmd": "browser", "op": "launch", "executable": fake_b.script, "take_over": true}));
    assert_eq!(taken["ok"], true, "{taken}");
    assert!(gone(pid_a).await, "the first proxy's browser was not ended");
    assert_eq!(fake_a.file("term").as_deref(), Some("term\n"));
    assert!(taken["notes"].to_string().contains(&format!("pid {pid_a}")), "{taken}");
    fake_b.argv().await;
    let pid_b = fake_b.pid("pid").unwrap();
    // The first proxy knows its browser is gone, and its quit leaves the new one alone.
    assert_eq!(first.ask(json!({"cmd": "browser", "op": "status"}))["running"], Value::Null);
    let quit = first.ask(json!({"cmd": "browser", "op": "quit"}));
    assert_eq!(quit["ok"], true, "{quit}");
    assert_eq!(quit["quit"]["leftovers"], json!([]), "{quit}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(alive(pid_b), "the first proxy's quit ended the browser the second one launched");
    assert_eq!(second.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
    assert!(gone(pid_b).await);
}

/// The hosts whose responses offered HTTP/3 (`Alt-Svc: h3=…`) are what the next launch is
/// offered, and what it takes when it is given no list.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_that_offered_http3_are_offered_for_the_next_launch() {
    let origin = origin_tls(&["http/1.1"]);
    origin.respond_with("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nalt-svc: h2=\":443\", h3=\":443\"; ma=86400\r\n\r\nok");
    let proxy = proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let port = origin.addr.port();
    let tunnel = connect_through(proxy.addr, &format!("localhost:{port}")).await;
    let mut tls = tls_connect(tunnel, &proxy.ca_pem(), "localhost", &["http/1.1"]).await.unwrap();
    tls.write_all(format!("GET /offer HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    assert!(String::from_utf8_lossy(&answer).contains("alt-svc: h2=\":443\", h3=\":443\""), "{}", String::from_utf8_lossy(&answer));
    proxy.entries(1).await;

    let status = proxy.ask(json!({"cmd": "browser", "op": "status"}));
    assert_eq!(status["h3_hosts"], json!(["localhost"]), "{status}");
    let fake = Fake::new(proxy.tmp.path(), false);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}))["ok"], true);
    assert!(fake.argv().await.contains(&"--origin-to-force-quic-on=localhost:1".to_string()));
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
}

/// While a browser it launched runs, the proxy port takes TLS that comes without
/// `CONNECT`: the site is the name the ClientHello gives, its port the request's own
/// (`Host`, `:authority`; 443 when they name none). Over HTTP/1.1 and HTTP/2, recorded as a
/// connection of the browser's.
#[tokio::test(flavor = "multi_thread")]
async fn a_tls_client_without_connect_reaches_its_site_by_sni() {
    let origin = origin_tls(&["h2", "http/1.1"]);
    let proxy = proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    let fake = Fake::new(proxy.tmp.path(), false);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}))["ok"], true);
    fake.argv().await;
    let port = origin.addr.port();

    // HTTP/1.1, straight to the proxy port: no CONNECT, the site named in the hello.
    let io = TcpStream::connect(proxy.addr).await.unwrap();
    let mut tls = tls_connect(io, &proxy.ca_pem(), "localhost", &["http/1.1"]).await.unwrap();
    tls.write_all(format!("GET /by-sni HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    // HTTP/2: the port is in `:authority`.
    let io = TcpStream::connect(proxy.addr).await.unwrap();
    let tls = tls_connect(io, &proxy.ca_pem(), "localhost", &["h2"]).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::get(format!("https://localhost:{port}/by-sni-h2")).body(()).unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    assert_eq!(response.await.unwrap().status(), 200);

    let entries = proxy.entries(2).await;
    let urls: Vec<&str> = entries.iter().map(|e| e.json["url"].as_str().unwrap()).collect();
    assert_eq!(urls, [format!("https://localhost:{port}/by-sni"), format!("https://localhost:{port}/by-sni-h2")]);
    assert_eq!(entries[1].json["proto"], "HTTP/2.0");
    let seen: Vec<String> = origin.seen().iter().map(|seen| seen.target.clone()).collect();
    assert_eq!(seen, ["/by-sni", "/by-sni-h2"]);
    // The connection came from the browser, as its record and its line say.
    let conn = entries[0].json["conn"].as_u64().unwrap();
    let record: Value = serde_json::from_str(&proxy.reader().connection_json(conn).unwrap()).unwrap();
    assert_eq!((record["via"].as_str(), record["target"].as_str()), (Some("browser"), Some("localhost:443")), "{record}");
    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    assert!(index.lines().any(|line| line.contains("\"kind\":\"conn\"") && line.contains("\"via\":\"browser\"")), "{index}");

    // A hello that names no server cannot be told where it goes: refused, and said so.
    let io = TcpStream::connect(proxy.addr).await.unwrap();
    assert!(tls_connect_without_sni(io, &proxy.ca_pem(), "localhost", &["http/1.1"]).await.is_err());
    let entries = proxy.entries(3).await;
    assert!(entries[2].json["reason"].as_str().unwrap().contains("names no server"), "{}", entries[2].line);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
}

/// While a browser it launched runs, every other client of the proxy port is served as it
/// always was: inside a `CONNECT` tunnel the requests go where the tunnel goes, whatever their
/// `Host` says (plain HTTP and TLS alike), and a request in absolute form goes to its URL and
/// is not taken for the browser's.
#[tokio::test(flavor = "multi_thread")]
async fn connect_and_absolute_form_clients_are_unchanged_while_a_browser_runs() {
    let (plain_a, plain_b) = (origin_raw_h1(), origin_raw_h1());
    let (tls_a, tls_b) = (origin_tls(&["http/1.1"]), origin_tls(&["http/1.1"]));
    let roots = format!("{}{}", tls_a.root_pem, tls_b.root_pem);
    let proxy = proxy(|cfg| cfg.upstream.extra_roots_pem = Some(roots)).await;
    let fake = Fake::new(proxy.tmp.path(), false);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}))["ok"], true);
    fake.argv().await;

    // `curl -p -x http://proxy http://A/marker -H "Host: B"`: a tunnel to A, a request in it
    // whose Host names B.
    let mut tunnel = connect_through(proxy.addr, &plain_a.authority()).await;
    tunnel.write_all(format!("GET /in-tunnel HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", plain_b.authority()).as_bytes()).await.unwrap();
    let answer = String::from_utf8_lossy(&read_to_close(&mut tunnel).await).into_owned();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(plain_a.seen().iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/in-tunnel"], "the request did not go where its tunnel goes");
    assert!(plain_b.seen().is_empty(), "the request in a CONNECT tunnel went where its Host said: {:?}", plain_b.seen());

    // The same over TLS inside the tunnel.
    let tunnel = connect_through(proxy.addr, &format!("localhost:{}", tls_a.addr.port())).await;
    let mut tls = tls_connect(tunnel, &proxy.ca_pem(), "localhost", &["http/1.1"]).await.unwrap();
    tls.write_all(format!("GET /in-tls-tunnel HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n", tls_b.addr.port()).as_bytes()).await.unwrap();
    let answer = String::from_utf8_lossy(&read_to_close(&mut tls).await).into_owned();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(tls_a.seen().iter().map(|s| s.target.as_str()).collect::<Vec<_>>(), ["/in-tls-tunnel"], "the request did not go where its tunnel goes");
    assert!(tls_b.seen().is_empty(), "the request in a CONNECT tunnel went where its Host said: {:?}", tls_b.seen());

    // Absolute form: the URL, and a connection of a proxy client, not of the browser.
    let res = raw_exchange(proxy.addr, "GET", format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", plain_a.url("/absolute"), plain_b.authority()).as_bytes()).await;
    assert_eq!(res.status, 200, "{}", res.head);
    assert_eq!(plain_a.seen().last().unwrap().target, "/absolute");
    assert!(plain_b.seen().is_empty());
    let entries = proxy.entries(3).await;
    let absolute = entries.iter().find(|e| e.json["url"].as_str().is_some_and(|url| url.ends_with("/absolute"))).unwrap();
    let record: Value = serde_json::from_str(&proxy.reader().connection_json(absolute.json["conn"].as_u64().unwrap()).unwrap()).unwrap();
    assert_eq!(record["via"], "plain", "{record}");
    for entry in &entries {
        let record: Value = serde_json::from_str(&proxy.reader().connection_json(entry.json["conn"].as_u64().unwrap()).unwrap()).unwrap();
        assert_ne!(record["via"], "browser", "{}: {record}", entry.line);
    }
    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    assert!(!index.contains("\"via\":\"browser\""), "{index}");
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
}

/// While a browser it launched runs, plain HTTP in origin form on the proxy port is the
/// browser's (its `http://` and its network-time query come so): the site is `Host`, port
/// 80 unless it says another. A request for the proxy's own port goes nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn plain_http_in_origin_form_reaches_its_site_by_host_and_never_the_proxy_itself() {
    let origin = origin_raw_h1();
    let proxy = proxy(|_| {}).await;
    // Before a browser runs, a request in origin form is refused, as it always was.
    let refused = raw_exchange(proxy.addr, "GET", format!("GET /early HTTP/1.1\r\nHost: {}\r\n\r\n", origin.authority()).as_bytes()).await;
    assert_eq!(refused.status, 400, "{}", refused.head);

    let fake = Fake::new(proxy.tmp.path(), false);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}))["ok"], true);
    fake.argv().await;
    let res = raw_exchange(proxy.addr, "GET", format!("GET /hello?x=1 HTTP/1.1\r\nHost: {}\r\n\r\n", origin.authority()).as_bytes()).await;
    assert_eq!(res.status, 200, "{}", res.head);
    assert_eq!(origin.seen().last().unwrap().target, "/hello?x=1");

    // The proxy's own port, by address and by name: refused, not sent round.
    let before = origin.seen().len();
    for host in [format!("127.0.0.1:{}", proxy.addr.port()), format!("localhost:{}", proxy.addr.port())] {
        let res = raw_exchange(proxy.addr, "GET", format!("GET /loop HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).await;
        assert_eq!(res.status, 400, "{host}: {}", res.head);
    }
    let entries = proxy.entries(4).await;
    assert_eq!(entries[1].json["url"], format!("http://{}/hello?x=1", origin.authority()));
    for entry in &entries[2..] {
        assert!(entry.json["err"].as_str().unwrap().contains("the proxy itself"), "{}", entry.line);
    }
    assert_eq!(origin.seen().len(), before);

    // The browser gone, origin form is refused again.
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
    let refused = raw_exchange(proxy.addr, "GET", format!("GET /late HTTP/1.1\r\nHost: {}\r\n\r\n", origin.authority()).as_bytes()).await;
    assert_eq!(refused.status, 400, "{}", refused.head);
}

/// The `dns` rules (stage 7) hold for the launched browser's connections as for every
/// client's: its TLS by the name in its hello, its plain HTTP by `Host`. And a name spoofed
/// to the proxy's own address is the proxy itself: refused, not sent round.
#[tokio::test(flavor = "multi_thread")]
async fn the_launched_browsers_connections_resolve_spoofed_names_by_the_rules() {
    let origin = origin_tls_for(&["http/1.1"], &["*.spoofed.test"]);
    let plain = origin_raw_h1();
    let proxy = proxy(|cfg| cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone())).await;
    proxy.running().set_rules(geist_core::rules::Rules::from_json(&json!({"version": 1, "dns": [{"host": "*.spoofed.test", "to": "127.0.0.1"}]})).unwrap()).unwrap();
    let fake = Fake::new(proxy.tmp.path(), false);
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "launch", "executable": fake.script}))["ok"], true);
    fake.argv().await;

    // TLS straight to the proxy port, the site named in the hello.
    let host = format!("b.spoofed.test:{}", origin.addr.port());
    let io = TcpStream::connect(proxy.addr).await.unwrap();
    let mut tls = tls_connect(io, &proxy.ca_pem(), "b.spoofed.test", &["http/1.1"]).await.unwrap();
    tls.write_all(format!("GET /by-sni HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
    // Plain HTTP in origin form, by its Host.
    let res = raw_exchange(proxy.addr, "GET", format!("GET /by-host HTTP/1.1\r\nHost: p.spoofed.test:{}\r\n\r\n", plain.addr.port()).as_bytes()).await;
    assert_eq!(res.status, 200, "{}", res.head);
    // A name the rule sends to this machine, at the proxy's own port: the proxy itself.
    let res = raw_exchange(proxy.addr, "GET", format!("GET /loop HTTP/1.1\r\nHost: me.spoofed.test:{}\r\n\r\n", proxy.addr.port()).as_bytes()).await;
    assert_eq!(res.status, 400, "{}", res.head);

    let entries = proxy.entries(3).await;
    for entry in &entries[..2] {
        let raw = proxy.reader().raw(entry.seq).unwrap();
        assert!(raw.rules.contains(&"dns#0".to_string()) && raw.notes.iter().any(|n| n.starts_with("dns#0: ")), "{raw:#?}");
    }
    assert!(entries[2].json["err"].as_str().unwrap().contains("the proxy itself"), "{}", entries[2].line);
    assert_eq!((origin.seen()[0].target.as_str(), plain.seen()[0].target.as_str(), plain.seen().len()), ("/by-sni", "/by-host", 1));
    assert_eq!(proxy.ask(json!({"cmd": "browser", "op": "quit"}))["ok"], true);
}
