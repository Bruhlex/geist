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

/// The fake browser: `browser` in a directory of its own, and what it writes there.
struct Fake {
    dir: PathBuf,
    script: PathBuf,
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
    fn new(root: &Path, with_helper: bool) -> Fake {
        let dir = root.join("fake browser");
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("browser");
        std::fs::write(&script, SCRIPT).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        if with_helper {
            std::fs::write(dir.join("with-helper"), "").unwrap();
        }
        Fake { dir, script }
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

/// The base64 SHA-256 of the CA's SubjectPublicKeyInfo, worked out here from `ca.pem`.
fn pin_of(ca_pem: &str) -> String {
    use sha2::Digest as _;
    let (_, pem) = x509_parser::pem::parse_x509_pem(ca_pem.as_bytes()).unwrap();
    let cert = pem.parse_x509().unwrap();
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(cert.public_key().raw))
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
