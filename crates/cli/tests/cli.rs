//! The binary, run as a user would run it. Nothing here touches the keychain or the
//! network settings: `ca install`, `ca uninstall`, `system-proxy on`, `system-proxy off` and
//! `run --system-proxy` are never run. `system-proxy status` is: it reads one file.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn geist(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_geist")).args(args).output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn ca_init(dir: &Path) -> Output {
    geist(&["ca", "init", "--ca-dir", dir.to_str().unwrap()])
}

#[test]
fn ca_init_creates_and_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ca");
    let out = ca_init(&dir);
    assert!(out.status.success(), "{out:?}");
    let pem_path = dir.join("ca.pem");
    assert!(stdout(&out).contains(pem_path.to_str().unwrap()), "{}", stdout(&out));
    assert!(stdout(&out).contains("Geist CA ("), "{}", stdout(&out));
    assert!(!stdout(&out).contains("already exists"));
    let pem = std::fs::read(&pem_path).unwrap();
    let key = std::fs::read(dir.join("ca.key")).unwrap();

    let again = ca_init(&dir);
    assert!(again.status.success(), "{again:?}");
    assert!(stdout(&again).contains("already exists"), "{}", stdout(&again));
    assert!(stdout(&again).contains(pem_path.to_str().unwrap()));
    assert_eq!(std::fs::read(&pem_path).unwrap(), pem);
    assert_eq!(std::fs::read(dir.join("ca.key")).unwrap(), key);
    for out in [&out, &again] {
        assert!(!stdout(out).contains("PRIVATE KEY"));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("PRIVATE KEY"));
    }
}

#[test]
fn a_ca_directory_others_can_read_is_warned_about() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ca");
    let first = ca_init(&dir);
    assert!(first.status.success() && first.stderr.is_empty(), "{first:?}");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let again = ca_init(&dir);
    assert!(again.status.success(), "{again:?}");
    let said = String::from_utf8_lossy(&again.stderr).into_owned();
    assert!(said.contains("warning") && said.contains("chmod 700"), "{said}");
}

#[test]
fn ca_export_writes_pem_and_no_key() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ca");
    assert!(ca_init(&dir).status.success());

    let out = geist(&["ca", "export", "--ca-dir", dir.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout(&out).starts_with("-----BEGIN CERTIFICATE-----"), "{}", stdout(&out));
    assert!(!stdout(&out).contains("PRIVATE KEY"));
    assert_eq!(stdout(&out), std::fs::read_to_string(dir.join("ca.pem")).unwrap());

    let file = tmp.path().join("out.pem");
    let out = geist(&["ca", "export", "--ca-dir", dir.to_str().unwrap(), "--out", file.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!written.contains("PRIVATE KEY"));
    assert!(!stdout(&out).contains("BEGIN"));
}

#[test]
fn ca_export_without_a_ca_fails_and_creates_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ca");
    let out = geist(&["ca", "export", "--ca-dir", dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("ca init"));
    assert!(!dir.exists());
}

/// A site: answers every request on 127.0.0.1 with `200 ok`.
fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    // One request head (the tests send no bodies), one answer.
                    let mut seen = false;
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => return,
                            Ok(_) if line == "\r\n" && seen => break,
                            Ok(_) => seen = true,
                        }
                    }
                    if stream.write_all(b"HTTP/1.1 200 OK\r\nX-Site-Header: from-site\r\nContent-Length: 2\r\n\r\nok").is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// One GET through the proxy; the whole answer as text.
fn get_through(proxy: &str, url: &str, extra_header: &str) -> String {
    let mut stream = TcpStream::connect(proxy).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let host = url.trim_start_matches("http://").split('/').next().unwrap();
    stream.write_all(format!("GET {url} HTTP/1.1\r\nHost: {host}\r\n{extra_header}Connection: close\r\n\r\n").as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

/// `geist run` as a child process, everything it touches inside `dir`.
struct Run {
    child: Child,
    /// What it printed so far.
    printed: Arc<Mutex<Vec<String>>>,
    /// `127.0.0.1:port` of the HTTP proxy port, as printed.
    http: String,
    session: PathBuf,
    control: PathBuf,
}

impl Run {
    fn start(dir: &Path, session: &str, extra: &[&str]) -> Run {
        Run::start_in(dir, Some(session), extra, &[])
    }

    /// [`Run::start`] with the session given by path or (`None`) left to the proxy, which
    /// makes it in its sessions directory (`GEIST_SESSIONS` among `env`, for a test).
    fn start_in(dir: &Path, session: Option<&str>, extra: &[&str], env: &[(&str, &Path)]) -> Run {
        let (given, control) = (session.map(|session| dir.join(session)), dir.join("c.sock"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_geist"));
        command.args(["run", "--listen", "127.0.0.1:0", "--no-socks"]).args(["--ca-dir", dir.join("ca").to_str().unwrap()]);
        if let Some(session) = &given {
            command.args(["--session", session.to_str().unwrap()]);
        }
        let mut child = command
            .args(["--control", control.to_str().unwrap()])
            .args(extra)
            .envs(env.iter().map(|(name, value)| (*name, *value)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let printed: Arc<Mutex<Vec<String>>> = Arc::default();
        let (sink, out) = (printed.clone(), child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                sink.lock().unwrap().push(line);
            }
        });
        let mut run = Run { child, printed, http: String::new(), session: given.unwrap_or_default(), control };
        let line = run.wait_for_line("http proxy");
        run.http = line.split_whitespace().last().unwrap().to_string();
        if run.session.as_os_str().is_empty() {
            let line = run.wait_for_line("session      ");
            run.session = PathBuf::from(line.trim_start_matches("session").trim());
        }
        run
    }

    fn printed(&self) -> Vec<String> {
        self.printed.lock().unwrap().clone()
    }

    /// The first printed line containing `what`. Panics after twenty seconds.
    fn wait_for_line(&mut self, what: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(line) = self.printed().into_iter().find(|l| l.contains(what)) {
                return line;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                let mut stderr = String::new();
                let _ = self.child.stderr.take().unwrap().read_to_string(&mut stderr);
                panic!("`run` exited ({status}) before printing {what:?}: {stderr}");
            }
            assert!(Instant::now() < deadline, "`run` never printed {what:?}; so far: {:?}", self.printed());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "`run` did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The index lines of what has ended: without the `begin` line each exchange gets
    /// when it starts.
    fn index(&self) -> Vec<String> {
        std::fs::read_to_string(self.session.join("index.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.contains("\"kind\":\"begin\""))
            .map(str::to_string)
            .collect()
    }

    fn wait_index(&self, n: usize) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.index().len() < n {
            assert!(Instant::now() < deadline, "the session has {} lines, expected {n}", self.index().len());
            std::thread::sleep(Duration::from_millis(20));
        }
        self.index()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn run_says_which_identity_sites_are_shown() {
    for (flags, line) in [
        (&[][..], "upstream     mirror (nearest profile when a client cannot be mirrored)"),
        (&["--identity", "plain"][..], "upstream     plain"),
        (&["--profile", "firefox_151"][..], "upstream     profile:firefox_151"),
        (&["--identity", "profile"][..], "upstream     profile:chrome_149"),
        (&["--identity", "mirror", "--upstream-proxy", "http://user:secret@127.0.0.1:9"][..], "upstream     mirror (nearest profile when a client cannot be mirrored) via http://127.0.0.1:9"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut run = Run::start(tmp.path(), "session", flags);
        let printed = run.printed();
        assert!(printed.iter().any(|l| l == line), "{flags:?}: {printed:#?}");
        let control = run.control.to_str().unwrap().to_string();
        assert!(geist(&["stop", "--control", &control]).status.success());
        assert_eq!(run.wait_exit().code(), Some(0));
    }
}

#[test]
fn run_reads_http3_on_loopback_when_asked_and_refuses_what_cannot_be() {
    let tmp = tempfile::tempdir().unwrap();
    let mut run = Run::start(tmp.path(), "session", &["--h3", "127.0.0.1:0", "--h3-upstream", "quic"]);
    let line = run.wait_for_line("http/3");
    assert!(line.contains("(UDP)") && line.contains("plain-quic"), "{line}");
    let addr = line.split_whitespace().nth(1).unwrap().to_string();
    assert!(addr.starts_with("127.0.0.1:") && !addr.ends_with(":0"), "{line}");
    let control = run.control.to_str().unwrap().to_string();
    let status = geist(&["status", "--control", &control]);
    let reply: serde_json::Value = serde_json::from_str(stdout(&status).trim()).unwrap();
    assert_eq!(reply["quic"]["h3"], addr.as_str(), "{reply}");
    assert!(geist(&["stop", "--control", &control]).status.success());
    assert_eq!(run.wait_exit().code(), Some(0));

    // Not on the network; and not over QUIC through an upstream proxy.
    for (flags, why) in [
        (&["--h3", "0.0.0.0:0"][..], "loopback only"),
        (&["--h3", "127.0.0.1:0", "--h3-upstream", "quic", "--upstream-proxy", "http://127.0.0.1:9"][..], "do not go together"),
    ] {
        let dir = tmp.path().join(flags.len().to_string());
        let out = geist(&[&["run", "--listen", "127.0.0.1:0", "--no-socks", "--ca-dir", dir.join("ca").to_str().unwrap(), "--session", dir.join("s").to_str().unwrap()][..], flags].concat());
        assert!(!out.status.success(), "{flags:?}: {out:?}");
        assert!(stderr(&out).contains(why), "{flags:?}: {}", stderr(&out));
    }
}

#[test]
fn run_prints_where_it_listens_and_records() {
    let tmp = tempfile::tempdir().unwrap();
    let site = origin();
    let mut run = Run::start(tmp.path(), "session", &[]);
    assert!(run.http.starts_with("127.0.0.1:") && !run.http.ends_with(":0"), "{}", run.http);
    let printed = run.printed().join("\n");
    assert!(printed.contains(run.session.to_str().unwrap()), "{printed}");
    assert!(printed.contains(run.control.to_str().unwrap()), "{printed}");
    assert!(!printed.contains("PRIVATE KEY"));
    // It made the CA, since there was none.
    assert!(tmp.path().join("ca/ca.pem").is_file());

    let url = format!("http://{site}/hello?a=1");
    let answer = get_through(&run.http, &url, "");
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n") && answer.ends_with("ok"), "{answer}");
    // One line per exchange on stdout.
    let line = run.wait_for_line(&url);
    assert!(line.contains("200") && line.contains("GET"), "{line}");

    let control = run.control.to_str().unwrap().to_string();
    let status = geist(&["status", "--control", &control]);
    assert!(status.status.success(), "{status:?}");
    let reply: serde_json::Value = serde_json::from_str(stdout(&status).trim()).unwrap();
    assert_eq!(reply["http"], run.http.as_str());
    assert_eq!(reply["exchanges"], 1);
    assert_eq!(reply["session"], run.session.to_str().unwrap());

    let stop = geist(&["stop", "--control", &control]);
    assert!(stop.status.success(), "{stop:?}");
    assert_eq!(run.wait_exit().code(), Some(0));
    assert!(!run.control.exists(), "the control socket was left behind");
    assert!(TcpStream::connect(&run.http).is_err());

    let index = run.index();
    assert_eq!(index.len(), 1, "{index:?}");
    let entry: serde_json::Value = serde_json::from_str(&index[0]).unwrap();
    assert_eq!((entry["url"].as_str(), entry["status"].as_u64()), (Some(url.as_str()), Some(200)));

    // Nobody is there any more.
    let status = geist(&["status", "--control", &control]);
    assert_eq!(status.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&status.stderr).contains("no proxy answers"), "{status:?}");
}

/// A session an earlier run made in `sessions`, started on day `day` of November.
fn earlier_session(sessions: &Path, name: &str, day: u8) {
    let dir = sessions.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.jsonl"), b"").unwrap();
    drop(geist_core::autosave::mark(&dir, &format!("2026-11-{day:02}T10:00:00.000+01:00")).unwrap());
}

#[test]
fn run_keeps_to_the_auto_save_limits_and_mirrors_its_session() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    earlier_session(&sessions, "2026-11-27T10-00-00-1", 27);
    earlier_session(&sessions, "2026-11-28T10-00-00-2", 28);
    let share = tmp.path().join("share");
    let site = origin();
    let mut run = Run::start_in(tmp.path(), None, &["--auto-save-keep", "2", "--mirror", share.to_str().unwrap()], &[("GEIST_SESSIONS", &sessions)]);
    // Its session is one of the proxy's own, in the sessions directory, and marked.
    assert_eq!(run.session.parent(), Some(sessions.as_path()), "{:?}", run.session);
    assert!(run.session.join("auto-save.json").is_file());
    let printed = run.printed().join("\n");
    assert!(printed.contains(&format!("auto-save    keep 2 sessions in {}; removed 1 at start", sessions.display())), "{printed}");
    assert!(printed.contains(&format!("removed {}", sessions.join("2026-11-27T10-00-00-1").display())), "{printed}");
    let mirror = share.join(run.session.file_name().unwrap());
    assert!(printed.contains(&format!("mirror       {}", mirror.display())), "{printed}");
    assert!(!sessions.join("2026-11-27T10-00-00-1").exists() && sessions.join("2026-11-28T10-00-00-2").exists());

    let answer = get_through(&run.http, &format!("http://{site}/m"), "");
    assert!(answer.ends_with("ok"), "{answer}");
    run.wait_for_line("/m");
    let control = run.control.to_str().unwrap().to_string();
    let status: serde_json::Value = serde_json::from_str(stdout(&geist(&["status", "--control", &control])).trim()).unwrap();
    assert_eq!((status["auto_save"]["keep"].as_u64(), status["auto_save"]["removed"].as_u64(), status["auto_save"]["marked"].as_bool()), (Some(2), Some(1), Some(true)), "{status}");
    assert_eq!((status["mirror"]["to"].as_str(), status["mirror"]["ok"].as_bool()), (mirror.to_str(), Some(true)), "{status}");
    assert!(geist(&["stop", "--control", &control]).status.success());
    assert_eq!(run.wait_exit().code(), Some(0));
    // Stopped, the copy is whole.
    assert_eq!(std::fs::read(mirror.join("index.jsonl")).unwrap(), std::fs::read(run.session.join("index.jsonl")).unwrap());
    assert!(mirror.join("raw/000001.json").is_file());

    // Given by path, a session is not marked; and 0 is not a number of sessions to keep.
    let given = Run::start_in(tmp.path(), Some("given"), &["--auto-save-keep", "1"], &[("GEIST_SESSIONS", &sessions)]);
    assert!(!given.session.join("auto-save.json").exists());
    drop(given);
    let out = geist(&["run", "--auto-save-keep", "0"]);
    assert!(!out.status.success() && stderr(&out).contains("at least 1"), "{out:?}");
    let out = geist(&["run", "--auto-save-max-gb", "-1"]);
    assert!(!out.status.success(), "{out:?}");
}

#[test]
fn run_takes_reverse_proxies_and_forwards_and_refuses_one_to_itself() {
    let tmp = tempfile::tempdir().unwrap();
    let site = origin();
    let mut run = Run::start(tmp.path(), "session", &["--reverse", &format!("127.0.0.1:0=http://{site}"), "--forward", &format!("127.0.0.1:0={site}")]);
    let reverse = run.wait_for_line("reverse      ");
    assert!(reverse.contains(&format!("→ http://{site}")), "{reverse}");
    let reverse_addr = reverse.split_whitespace().nth(1).unwrap().to_string();
    assert!(reverse_addr.starts_with("127.0.0.1:") && !reverse_addr.ends_with(":0"), "{reverse}");
    let forward = run.wait_for_line("forward      ");
    assert!(forward.contains(&format!("→ {site}")), "{forward}");
    let forward_addr = forward.split_whitespace().nth(1).unwrap().to_string();

    // A client that knows nothing of a proxy, at the reverse proxy: its path, to the site.
    let mut tcp = TcpStream::connect(&reverse_addr).unwrap();
    tcp.write_all(format!("GET /through-reverse HTTP/1.1\r\nHost: {reverse_addr}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK") && answer.ends_with("ok"), "{answer}");
    let line = run.wait_for_line("/through-reverse");
    assert!(line.contains(&format!("http://{site}/through-reverse")), "{line}");
    // The same bytes through the forward, unread: a tunnel line.
    let mut tcp = TcpStream::connect(&forward_addr).unwrap();
    tcp.write_all(b"GET /forwarded HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut head = [0u8; 15];
    tcp.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 200 OK");
    drop(tcp);
    let line = run.wait_for_line("tunnel");
    assert!(line.contains(&format!("forward {forward_addr}")), "{line}");
    let control = run.control.to_str().unwrap().to_string();
    let status: serde_json::Value = serde_json::from_str(stdout(&geist(&["status", "--control", &control])).trim()).unwrap();
    assert_eq!(status["reverse"][0]["listen"], reverse_addr.as_str(), "{status}");
    assert_eq!(status["forward"][0]["target"], site.to_string().as_str(), "{status}");
    assert!(geist(&["stop", "--control", &control]).status.success());
    assert_eq!(run.wait_exit().code(), Some(0));

    // One to the proxy's own port is refused at start; a spec that is not one, by clap.
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = tmp.path().join("loop");
    let out = geist(&["run", "--listen", &format!("127.0.0.1:{port}"), "--no-socks", "--ca-dir", dir.join("ca").to_str().unwrap(), "--session", dir.join("s").to_str().unwrap(), "--forward", &format!("127.0.0.1:0=localhost:{port}")]);
    assert!(!out.status.success() && stderr(&out).contains("the proxy itself"), "{out:?}");
    assert!(!dir.join("s").exists());
    let out = geist(&["run", "--reverse", "8443=api.shop.example"]);
    assert!(!out.status.success() && stderr(&out).contains("http:// or https://"), "{out:?}");
}

#[test]
fn run_takes_client_certificates_and_an_allow_list() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    // A certificate and its key, made here: rcgen, a self-signed one.
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, "client.test");
    let cert = params.self_signed(&key).unwrap();
    let (cert_path, key_path) = (tmp.path().join("client.pem"), tmp.path().join("client-key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let given = format!("*.shop.test={},{}", cert_path.display(), key_path.display());

    let mut run = Run::start(tmp.path(), "session", &["--client-cert", &given, "--allow", "192.0.2.0/24", "--allow", "10.0.0.5"]);
    let line = run.wait_for_line("client cert  ");
    assert!(line.contains("*.shop.test") && line.contains("CN=client.test") && line.contains(&cert_path.display().to_string()), "{line}");
    let line = run.wait_for_line("allow        ");
    assert!(line.contains("192.0.2.0/24, 10.0.0.5/32") && line.contains("closed unanswered"), "{line}");
    let control = run.control.to_str().unwrap().to_string();
    let status: serde_json::Value = serde_json::from_str(stdout(&geist(&["status", "--control", &control])).trim()).unwrap();
    assert_eq!(status["allow"], serde_json::json!(["192.0.2.0/24", "10.0.0.5/32"]), "{status}");
    assert!(geist(&["stop", "--control", &control]).status.success());
    assert_eq!(run.wait_exit().code(), Some(0));

    // A key others can read stops the start; so does a range that is none.
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let dir = tmp.path().join("again");
    let out = geist(&["run", "--listen", "127.0.0.1:0", "--no-socks", "--ca-dir", dir.join("ca").to_str().unwrap(), "--session", dir.join("s").to_str().unwrap(), "--client-cert", &given]);
    assert!(!out.status.success() && stderr(&out).contains("can be read by others") && stderr(&out).contains("chmod 600"), "{out:?}");
    assert!(!dir.join("s").exists());
    let out = geist(&["run", "--allow", "192.168.1/24"]);
    assert!(!out.status.success() && stderr(&out).contains("not an address range"), "{out:?}");
    let out = geist(&["run", "--client-cert", "shop.test"]);
    assert!(!out.status.success() && stderr(&out).contains("HOST_PATTERN=CERT.pem,KEY.pem"), "{out:?}");
}

#[test]
fn attach_prints_index_lines_of_a_running_proxy() {
    let tmp = tempfile::tempdir().unwrap();
    let site = origin();
    let run = Run::start(tmp.path(), "session", &[]);
    let mut attached = Command::new(env!("CARGO_BIN_EXE_geist"))
        .args(["attach", "--control", run.control.to_str().unwrap()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(attached.stdout.take().unwrap()).lines();
    // Attached once it has said so on stderr; simplest is to ask again until a line comes.
    std::thread::sleep(Duration::from_millis(500));
    get_through(&run.http, &format!("http://{site}/attached"), "");
    // The line for the exchange's beginning, then the one for its end.
    let begin = lines.next().unwrap().unwrap();
    assert!(begin.contains("\"kind\":\"begin\"") && begin.contains("/attached"), "{begin}");
    let line = lines.next().unwrap().unwrap();
    assert_eq!(line, run.wait_index(1)[0]);
    let _ = attached.kill();
    let _ = attached.wait();
}

#[test]
fn session_is_readable_after_kill() {
    let tmp = tempfile::tempdir().unwrap();
    let site = origin();
    let mut run = Run::start(tmp.path(), "session", &[]);
    get_through(&run.http, &format!("http://{site}/one"), "");
    get_through(&run.http, &format!("http://{site}/two"), "");
    run.wait_index(2);

    // kill -9: no chance to tidy up.
    run.child.kill().unwrap();
    run.child.wait().unwrap();
    assert!(run.control.exists(), "a killed proxy leaves its socket file behind");

    let index = run.index();
    assert_eq!(index.len(), 2);
    for (line, path) in index.iter().zip(["/one", "/two"]) {
        let entry: serde_json::Value = serde_json::from_str(line).expect("a whole JSON line");
        assert!(entry["url"].as_str().unwrap().ends_with(path), "{line}");
        for file in [entry["file"].as_str().unwrap(), entry["raw"].as_str().unwrap()] {
            assert!(run.session.join(file).is_file(), "{file} is missing");
        }
    }

    // And `show` reads what the dead proxy left.
    let listing = geist(&["show", run.session.to_str().unwrap()]);
    assert!(listing.status.success(), "{listing:?}");
    assert_eq!(stdout(&listing).lines().count(), 2, "{}", stdout(&listing));
    let detail = geist(&["show", run.session.to_str().unwrap(), "2"]);
    assert!(detail.status.success(), "{detail:?}");
    assert!(stdout(&detail).contains("/two") && stdout(&detail).contains("x-site-header: from-site"), "{}", stdout(&detail));

    // The next start on the same control socket replaces the dead one's.
    let mut next = Run::start(tmp.path(), "session-2", &[]);
    let status = geist(&["status", "--control", next.control.to_str().unwrap()]);
    assert!(status.status.success(), "{status:?}");
    assert!(stdout(&status).contains(&next.http), "{}", stdout(&status));
    assert!(geist(&["stop", "--control", next.control.to_str().unwrap()]).status.success());
    assert_eq!(next.wait_exit().code(), Some(0));
}

/// A site that sends a response head promising 100 bytes, seven of them, and then nothing.
fn stalling_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                    line.clear();
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nX-Site-Header: from-site\r\nContent-Length: 100\r\n\r\npartial");
                std::thread::sleep(Duration::from_secs(600));
            });
        }
    });
    addr
}

#[test]
fn an_exchange_in_flight_survives_a_kill() {
    let tmp = tempfile::tempdir().unwrap();
    let site = stalling_origin();
    let mut run = Run::start(tmp.path(), "session", &[]);
    let mut client = TcpStream::connect(&run.http).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    client.write_all(format!("GET http://{site}/stalled HTTP/1.1\r\nHost: {site}\r\nX-Sent: by-client\r\n\r\n").as_bytes()).unwrap();
    // Wait until the part of the body the site did send has come through the proxy.
    let mut got = Vec::new();
    while !got.ends_with(b"partial") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        got.push(byte[0]);
    }

    // kill -9 with the response in flight.
    run.child.kill().unwrap();
    run.child.wait().unwrap();

    let session = run.session.to_str().unwrap();
    let listing = geist(&["show", session]);
    assert!(listing.status.success(), "{listing:?}");
    let listed = lines(&listing);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(listed[0].contains("/stalled") && listed[0].contains("200") && listed[0].contains("unfinished"), "{}", listed[0]);

    let detail = geist(&["show", session, "1"]);
    assert!(detail.status.success(), "{detail:?}");
    let text = stdout(&detail);
    assert!(text.contains("\nunfinished: "), "{text}");
    assert!(text.contains("X-Sent: by-client\n"), "the request head: {text}");
    assert!(text.contains("x-site-header: from-site\n"), "the response head: {text}");
    assert!(text.ends_with("\npartial\n"), "what had arrived of the body: {text}");

    let raw = geist(&["show", session, "1", "--raw"]);
    assert!(raw.status.success(), "{raw:?}");
    let raw: serde_json::Value = serde_json::from_str(&stdout(&raw)).unwrap();
    assert_eq!((raw["outcome"].as_str(), raw["status"].as_u64()), (Some("in flight"), Some(200)));
    // And it can be found.
    let found = geist(&["grep", session, "by-client"]);
    assert_eq!(found.status.code(), Some(0), "{found:?}");
}

/// Something that answers on a control socket the way no proxy does: `{"ok":false,…}`.
#[test]
fn stop_fails_when_the_answer_is_not_ok() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("c.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut line = String::new();
            let _ = BufReader::new(stream.try_clone().unwrap()).read_line(&mut line);
            let _ = stream.write_all(b"{\"ok\":false,\"error\":\"not today\"}\n");
        }
    });
    let out = geist(&["stop", "--control", path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!stdout(&out).contains("stopped"), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("not today"), "{out:?}");
}

#[test]
fn interrupt_stops_like_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let mut run = Run::start(tmp.path(), "session", &[]);
    assert!(Command::new("kill").args(["-INT", &run.child.id().to_string()]).status().unwrap().success());
    assert_eq!(run.wait_exit().code(), Some(0));
    assert!(!run.control.exists());
}

#[test]
fn lan_flag_is_required_for_a_public_bind() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
    let out = geist(&[
        "run", "--listen", "0.0.0.0:0", "--no-socks", "--ca-dir", &dir("ca"), "--session", &dir("session"), "--control", &dir("c.sock"),
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--lan"), "{out:?}");
    // Refused before anything was made.
    assert!(!tmp.path().join("session").exists() && !tmp.path().join("ca").exists());

    // The SOCKS port is held to the same rule.
    let out = geist(&[
        "run", "--listen", "127.0.0.1:0", "--socks", "0.0.0.0:0", "--ca-dir", &dir("ca"), "--session", &dir("session"), "--control", &dir("c.sock"),
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--lan"), "{out:?}");
}

/// Never run against the old behaviour, on purpose: before the fix this very command line
/// bound 0.0.0.0, which no test may do. What it replaced is pinned as a pure function in
/// `only_lan_opens_the_listeners_to_the_network`.
#[test]
fn lan_keeps_an_address_that_was_given() {
    let tmp = tempfile::tempdir().unwrap();
    // `Run::start` passes `--listen 127.0.0.1:0 --no-socks`.
    let mut run = Run::start(tmp.path(), "session", &["--lan", "--allow-local-targets"]);
    assert!(run.http.starts_with("127.0.0.1:"), "--lan moved a given address: {}", run.http);
    assert!(geist(&["stop", "--control", run.control.to_str().unwrap()]).status.success());
    assert_eq!(run.wait_exit().code(), Some(0));
    // Nothing is open to the network, so there is nothing to warn about.
    let mut stderr = String::new();
    run.child.stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
    assert!(!stderr.contains("warning"), "{stderr}");
}

/// `--profile` names the profile of `--identity profile`. Beside another identity it would
/// be dropped without a word, and a name that does not exist with it.
#[test]
fn run_refuses_a_profile_beside_an_identity_that_has_none() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
    for (identity, profile) in [("mirror", "firefox_151"), ("plain", "firefox_151"), ("mirror", "netscape_4")] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_geist"))
            .args(["run", "--listen", "127.0.0.1:0", "--no-socks", "--identity", identity, "--profile", profile])
            .args(["--ca-dir", &dir("ca"), "--session", &dir("s"), "--control", &dir("c.sock")])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // It must not start: a proxy that does runs until it is stopped.
        let mut code = None;
        for _ in 0..100 {
            code = child.try_wait().unwrap();
            if code.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if code.is_none() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("--identity {identity} --profile {profile}: the proxy started, and the profile was dropped without a word");
        }
        let mut stderr = String::new();
        child.stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
        assert_eq!(code.and_then(|status| status.code()), Some(2), "--identity {identity} --profile {profile}: {stderr}");
        assert!(stderr.contains("--profile") && stderr.contains("--identity"), "{stderr}");
        assert!(!tmp.path().join("s").exists(), "a session was begun");
    }
}

#[test]
fn run_refuses_an_unknown_profile_and_a_second_instance() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
    let out = geist(&[
        "run", "--listen", "127.0.0.1:0", "--no-socks", "--profile", "netscape_4", "--ca-dir", &dir("ca"), "--session", &dir("s"), "--control", &dir("c.sock"),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("chrome_149"), "{out:?}");

    let run = Run::start(tmp.path(), "session", &[]);
    let out = geist(&[
        "run", "--listen", "127.0.0.1:0", "--no-socks", "--ca-dir", &dir("ca"), "--session", &dir("other"), "--control", run.control.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"), "{out:?}");
}

/// A session as the proxy writes one, made through the library: a POST with a gzip JSON
/// answer, a 404, and a tunnel.
fn fixture_session(dir: &Path) -> Vec<u8> {
    use geist_core::http1::Header;
    use geist_core::session::{ExchangeMeta, Outcome, Session, TunnelRecord};
    let session = Session::create(dir).unwrap();
    let meta = |host: &str, method: &str, url: &str, headers: Vec<Header>| ExchangeMeta {
        client: "127.0.0.1:50000".to_string(),
        host: host.to_string(),
        method: method.to_string(),
        url: url.to_string(),
        proto: "HTTP/1.1".to_string(),
        upstream: "profile:chrome_149".to_string(),
        req_headers: headers,
        req_headers_normalised: false,
        req_head_raw: None,
        conn: None,
        stream: None,
    };

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(br#"{"item":"needle-in-json"}"#).unwrap();
    let compressed = gz.finish().unwrap();

    let headers = vec![Header::new("Host", b"shop.test"), Header::new("X-Token", b"secret-abc")];
    let mut first = session.begin(meta("shop.test", "POST", "https://shop.test/api/cart?x=1", headers)).unwrap();
    first.request_body(br#"{"a":1}"#).unwrap();
    first.response_head(200, vec![Header::new("content-type", b"application/json"), Header::new("content-encoding", b"gzip")]);
    first.response_body(&compressed).unwrap();
    first.finish(Outcome::Complete).unwrap();

    let mut second = session.begin(meta("other.test", "GET", "http://other.test/page", vec![Header::new("Host", b"other.test")])).unwrap();
    second.response_head(404, vec![Header::new("content-type", b"text/plain")]);
    second.response_body(b"nope").unwrap();
    second.finish(Outcome::Complete).unwrap();

    session
        .tunnel(TunnelRecord {
            client: "127.0.0.1:50001".to_string(),
            host: "pinned.test:443".to_string(),
            reason: "passthrough".to_string(),
            via: None,
            conn: None,
            up_bytes: 10,
            down_bytes: 20,
            ms: 5,
        })
        .unwrap();
    compressed
}

fn lines(out: &Output) -> Vec<String> {
    stdout(out).lines().map(str::to_string).collect()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn show_lists_then_prints_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    fixture_session(&dir);
    let dir_arg = dir.to_str().unwrap();

    let out = geist(&["show", dir_arg]);
    assert!(out.status.success(), "{out:?}");
    let listing = lines(&out);
    assert_eq!(listing.len(), 3, "{listing:#?}");
    // seq  time  status  method  host  path  ms  bytes  proto
    let first: Vec<&str> = listing[0].split_whitespace().collect();
    assert_eq!(first[0], "1");
    assert!(first[1].len() == 12 && first[1].as_bytes()[2] == b':' && first[1].as_bytes()[8] == b'.', "time of day, to the millisecond: {}", first[1]);
    assert_eq!(first[2..6], ["200", "POST", "shop.test", "/api/cart?x=1"]);
    assert!(listing[0].ends_with("HTTP/1.1"), "{}", listing[0]);
    let second: Vec<&str> = listing[1].split_whitespace().collect();
    assert_eq!(second[2..6], ["404", "GET", "other.test", "/page"]);
    assert!(listing[1].contains(" 4 B"), "the response's size: {}", listing[1]);
    // seq  time  tunnel  host  reason
    let third: Vec<&str> = listing[2].split_whitespace().collect();
    assert_eq!((third[0], &third[2..5]), ("3", &["tunnel", "pinned.test:443", "passthrough"][..]));

    let out = geist(&["show", dir_arg, "1"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stdout(&out), std::fs::read_to_string(dir.join("http/000001.txt")).unwrap());
    assert!(stdout(&out).contains("POST https://shop.test/api/cart?x=1") && stdout(&out).contains("needle-in-json"));

    // A tunnel has no detail file: its index line is all there is.
    let out = geist(&["show", dir_arg, "3"]);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout(&out).contains("\"kind\":\"tunnel\""), "{}", stdout(&out));
}

/// Two connections as the proxy records them, written here by hand in the format the files
/// have: an HTTP/2 one that was read, and a tunnel that was not.
fn fixture_connections(dir: &Path) {
    let h2 = serde_json::json!({
        "conn": 1, "start": "2026-11-29T10:00:00.000Z", "end": null, "client": "127.0.0.1:50000", "target": "10.0.0.7:443",
        "via": "socks5", "intercepted": true, "alpn": "h2",
        "client_hello": {"sni": "shop.test", "ja3": "771,4865,0,,", "ja3_hash": "aaaa", "ja4": "t13d0101h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "ja4_r": "r"},
        "server": null,
        "h2": {"fingerprint": "1:65536;2:0|15663105|0|m,a,s,p"},
        "identity": {"kind": "nearest", "profile": "chrome_149", "why": "no key share"},
    });
    let tunnel = serde_json::json!({
        "conn": 2, "start": "2026-11-29T10:00:01.000Z", "end": "2026-11-29T10:00:02.000Z", "client": "127.0.0.1:50001",
        "target": "pinned.test:443", "via": "connect", "intercepted": false, "alpn": null,
        "client_hello": {"sni": null, "ja3": "771,,,,", "ja3_hash": "cccc", "ja4": "t12i000000_000000000000_000000000000", "ja4_r": "r"},
        "server": null, "h2": null, "identity": null,
    });
    let plain = serde_json::json!({
        "conn": 3, "start": "2026-11-29T10:00:03.000Z", "end": null, "client": "127.0.0.1:50002", "target": null, "via": "plain",
        "intercepted": true, "alpn": null, "client_hello": null, "server": null, "h2": null, "identity": null,
    });
    for (id, record) in [(1, h2), (2, tunnel), (3, plain)] {
        std::fs::write(dir.join(format!("raw/conn/{id:06}.json")), serde_json::to_string_pretty(&record).unwrap()).unwrap();
        std::fs::write(dir.join(format!("tls/{id:06}.txt")), format!("conn {id}  the text of connection {id}\n\x1b[2J\n")).unwrap();
    }
    // What else is in that directory is not a connection.
    std::fs::write(dir.join("raw/conn/000001.events.jsonl"), "{}\n").unwrap();
    std::fs::write(dir.join("raw/conn/000009.json.tmp"), "{").unwrap();
}

#[test]
fn show_lists_connections_and_prints_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    fixture_session(&dir);
    let dir_arg = dir.to_str().unwrap();

    // A session without connections on record (as an earlier build wrote them) has none.
    let out = geist(&["show", dir_arg, "--conns"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stdout(&out), "");
    std::fs::remove_dir_all(dir.join("raw/conn")).unwrap();
    let out = geist(&["show", dir_arg, "--conns"]);
    assert!(out.status.success() && stdout(&out).is_empty(), "{out:?}");
    std::fs::create_dir(dir.join("raw/conn")).unwrap();

    fixture_connections(&dir);
    // id  client  host  ja4  http/2 fingerprint  identity
    let out = geist(&["show", dir_arg, "--conns"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        lines(&out),
        [
            "     1  127.0.0.1:50000  shop.test  t13d0101h2_aaaaaaaaaaaa_bbbbbbbbbbbb  1:65536;2:0|15663105|0|m,a,s,p  nearest:chrome_149",
            "     2  127.0.0.1:50001  pinned.test:443  t12i000000_000000000000_000000000000  -  -  not read",
            "     3  127.0.0.1:50002  -  -  -  -  not TLS",
        ]
    );

    // Into a pipe the text is exact.
    let out = geist(&["show", dir_arg, "--conn", "2"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stdout(&out), std::fs::read_to_string(dir.join("tls/000002.txt")).unwrap());

    let out = geist(&["show", dir_arg, "--conn", "9"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains("no connection 9") && stderr(&out).contains("it has 3"), "{out:?}");
    assert!(stdout(&out).is_empty());

    // One thing at a time.
    for both in [&["--conns", "--conn", "1"][..], &["1", "--conns"], &["1", "--conn", "1"], &["--conn", "1", "--raw"]] {
        let out = geist(&[&["show", dir_arg], both].concat());
        assert_eq!(out.status.code(), Some(2), "{both:?}: {out:?}");
    }
}

#[test]
fn show_of_an_exchange_names_its_connection_and_stream() {
    use geist_core::session::{ExchangeMeta, Outcome, Session};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    let session = Session::create(&dir).unwrap();
    let meta = ExchangeMeta {
        client: "127.0.0.1:50000".to_string(),
        host: "shop.test".to_string(),
        method: "GET".to_string(),
        url: "https://shop.test/".to_string(),
        proto: "HTTP/2.0".to_string(),
        upstream: "profile:chrome_149".to_string(),
        req_headers: Vec::new(),
        req_headers_normalised: false,
        req_head_raw: None,
        conn: Some(4),
        stream: Some(7),
    };
    session.begin(meta).unwrap().finish(Outcome::Complete).unwrap();
    let out = geist(&["show", dir.to_str().unwrap(), "1"]);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout(&out).contains("\nconn 4  stream 7  (tls/000004.txt)\n"), "{}", stdout(&out));
}

#[test]
fn show_unknown_seq_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    fixture_session(&dir);
    let out = geist(&["show", dir.to_str().unwrap(), "99"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains("99"), "{out:?}");
    assert!(stdout(&out).is_empty());

    let out = geist(&["show", tmp.path().join("nothing-here").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not a session"), "{out:?}");
}

#[test]
fn show_raw_prints_json() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    fixture_session(&dir);
    let out = geist(&["show", dir.to_str().unwrap(), "1", "--raw"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stdout(&out), std::fs::read_to_string(dir.join("raw/000001.json")).unwrap());
    let raw: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(raw["req_headers"][1], serde_json::json!(["X-Token", "secret-abc"]));
}

#[test]
fn grep_finds_by_url_and_by_header_value() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    fixture_session(&dir);
    let dir_arg = dir.to_str().unwrap();
    let listing = lines(&geist(&["show", dir_arg]));

    // By URL (the index line), as a regular expression.
    let out = geist(&["grep", dir_arg, r"cart\?x=\d"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(lines(&out), [listing[0].clone()]);
    // By a request header's value (the detail text).
    let out = geist(&["grep", dir_arg, "secret-abc"]);
    assert_eq!(lines(&out), [listing[0].clone()]);
    // Several exchanges, and tunnels too.
    let out = geist(&["grep", dir_arg, r"\.test"]);
    assert_eq!(lines(&out), listing);
    let out = geist(&["grep", dir_arg, "passthrough"]);
    assert_eq!(lines(&out), [listing[2].clone()]);
}

#[test]
fn grep_body_searches_raw_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    let compressed = fixture_session(&dir);
    assert!(!compressed.windows(6).any(|w| w == b"needle"));
    let dir_arg = dir.to_str().unwrap();
    let listing = lines(&geist(&["show", dir_arg]));

    // Text that exists only once the body is decoded: the readable layer has it.
    let out = geist(&["grep", dir_arg, "needle-in-json"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(lines(&out), [listing[0].clone()]);

    // Bytes that exist only in the body as it was sent (the gzip header): raw layer only.
    let magic = r"\x1f\x8b\x08";
    let out = geist(&["grep", dir_arg, magic]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let out = geist(&["grep", dir_arg, magic, "--body"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(lines(&out), [listing[0].clone()]);
    // A request body is searched as well.
    let out = geist(&["grep", dir_arg, r#"^\{"a":1\}$"#, "--body"]);
    assert_eq!(lines(&out), [listing[0].clone()]);
}

#[test]
fn grep_no_match_exits_1() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    fixture_session(&dir);
    let out = geist(&["grep", dir.to_str().unwrap(), "no-such-thing-anywhere", "--body"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stdout(&out).is_empty() && stderr(&out).is_empty(), "{out:?}");
    // A pattern that is not a regular expression is an error, not "no match".
    let out = geist(&["grep", dir.to_str().unwrap(), "("]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!stderr(&out).is_empty());
}

#[test]
fn latest_resolves_to_the_newest_session() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let with_env = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_geist")).args(args).env("GEIST_SESSIONS", &sessions).output().unwrap()
    };
    // None yet.
    let out = with_env(&["show", "latest"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains(sessions.to_str().unwrap()), "{out:?}");

    // The names sort the other way round: it is the time that counts.
    fixture_session(&sessions.join("zzz-older"));
    std::thread::sleep(Duration::from_millis(1100));
    let newer = sessions.join("aaa-newer");
    {
        use geist_core::session::{Session, TunnelRecord};
        let session = Session::create(&newer).unwrap();
        let record = TunnelRecord { client: "c".into(), host: "newest.test:443".into(), reason: "passthrough".into(), via: None, conn: None, up_bytes: 1, down_bytes: 1, ms: 1 };
        session.tunnel(record).unwrap();
    }
    std::fs::write(sessions.join("stray-file"), "not a session").unwrap();
    std::fs::create_dir(sessions.join("zzzz-not-a-session")).unwrap();

    let out = with_env(&["show", "latest"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(lines(&out).len(), 1);
    assert!(stdout(&out).contains("newest.test:443"), "{}", stdout(&out));
    let out = with_env(&["grep", "latest", "newest"]);
    assert!(out.status.success(), "{out:?}");
}

/// `show` with its output on a terminal (a pty made by script(1)).
fn on_a_terminal(args: &[&str]) -> Option<Vec<u8>> {
    if !Path::new("/usr/bin/script").exists() {
        return None;
    }
    let out = Command::new("/usr/bin/script")
        .args(["-q", "/dev/null", env!("CARGO_BIN_EXE_geist")])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

#[test]
fn show_does_not_let_a_site_drive_the_terminal() {
    use geist_core::http1::Header;
    use geist_core::session::{ExchangeMeta, Outcome, Session};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    let session = Session::create(&dir).unwrap();
    let mut x = session
        .begin(ExchangeMeta {
            client: "127.0.0.1:50000".to_string(),
            host: "evil.test".to_string(),
            method: "GET".to_string(),
            url: "http://evil.test/\u{1b}]0;owned\u{7}".to_string(),
            proto: "HTTP/1.1".to_string(),
            upstream: "profile:chrome_149".to_string(),
            req_headers: vec![Header::new("Host", b"evil.test")],
            req_headers_normalised: false,
            req_head_raw: None,
            conn: None,
            stream: None,
        })
        .unwrap();
    x.response_head(200, vec![Header::new("content-type", b"text/plain"), Header::new("x-esc", b"\x1b[2J")]);
    x.response_body(b"line one\n\x1b[31mred\x1b[0m\ttab\rback\n").unwrap();
    x.finish(Outcome::Complete).unwrap();
    drop(session);
    let dir = dir.to_str().unwrap();

    // Into a pipe or a file the text is exact: that is what scripts and `grep` read.
    let piped = geist(&["show", dir, "1"]);
    assert!(piped.stdout.windows(5).any(|w| w == b"\x1b[31m"), "{:?}", stdout(&piped));

    let Some(shown) = on_a_terminal(&["show", dir, "1"]) else {
        eprintln!("skipped: no /usr/bin/script to make a terminal with");
        return;
    };
    let text = String::from_utf8_lossy(&shown);
    assert!(!shown.contains(&0x1b) && !shown.contains(&0x07), "an escape sequence reached the terminal: {text:?}");
    assert!(text.contains("\\x1b[31mred\\x1b[0m\ttab\\x0dback"), "{text:?}");
    assert!(text.contains("x-esc: \\x1b[2J"), "{text:?}");
    assert!(text.contains("line one"), "{text:?}");
    // The listing carries the URL, which the client chose.
    let listed = on_a_terminal(&["show", dir]).unwrap();
    assert!(!listed.contains(&0x1b) && !listed.contains(&0x07), "{:?}", String::from_utf8_lossy(&listed));
    // --raw is the lossless record: JSON, which has no raw control characters to begin with.
    let raw = on_a_terminal(&["show", dir, "1", "--raw"]).unwrap();
    assert!(!raw.contains(&0x1b) && String::from_utf8_lossy(&raw).contains("\\u001b[2J"), "{:?}", String::from_utf8_lossy(&raw));
}

#[test]
fn mark_sets_and_clears_marks_and_show_lists_them() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    fixture_session(&dir);
    let dir_arg = dir.to_str().unwrap();
    let unmarked = lines(&geist(&["show", dir_arg]));
    let marks = || std::fs::read_to_string(dir.join("marks.json")).unwrap();

    // Several exchanges at once, several marks at once.
    let out = geist(&["mark", dir_arg, "1", "2", "--bookmark", "--highlight", "red"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(marks().trim_end(), r#"{"version":1,"entries":{"1":{"bookmark":true,"highlight":"red","strike":false},"2":{"bookmark":true,"highlight":"red","strike":false}},"selection":[]}"#);
    // It says what the exchanges it marked now look like: their lines as `show` has them.
    assert_eq!(lines(&out), [format!("{}  ★  red", unmarked[0]), format!("{}  ★  red", unmarked[1])]);
    // A mark that is not named stays as it is.
    assert!(geist(&["mark", dir_arg, "2", "--strike", "--no-bookmark", "--highlight", "gray"]).status.success());
    assert!(geist(&["mark", dir_arg, "3", "--strike"]).status.success(), "a tunnel is a line of the list like any other");
    let listing = lines(&geist(&["show", dir_arg]));
    assert_eq!(listing, [format!("{}  ★  red", unmarked[0]), format!("{}  gray  ~struck~", unmarked[1]), format!("{}  ~struck~", unmarked[2])]);

    // Taking everything off takes the entry out of the file, and the line is as it was.
    assert!(geist(&["mark", dir_arg, "1", "3", "--no-bookmark", "--no-highlight", "--no-strike"]).status.success());
    assert_eq!(marks().trim_end(), r#"{"version":1,"entries":{"2":{"bookmark":false,"highlight":"gray","strike":true}},"selection":[]}"#);
    assert_eq!(lines(&geist(&["show", dir_arg]))[0], unmarked[0]);

    // What cannot be done is refused whole, and says why.
    let before = marks();
    for (args, why) in [
        (&["mark", dir_arg, "2", "--highlight", "teal"][..], "teal"),
        (&["mark", dir_arg, "2"][..], "--bookmark"),
        (&["mark", dir_arg, "1", "9", "--bookmark"][..], "no exchange 9"),
        (&["mark", dir_arg, "--bookmark"][..], "SEQ"),
        (&["mark", dir_arg, "1", "--bookmark", "--no-bookmark"][..], "cannot be used with"),
        (&["mark", dir_arg, "1", "--highlight", "red", "--no-highlight"][..], "cannot be used with"),
        (&["mark", dir_arg, "1", "--strike", "--no-strike"][..], "cannot be used with"),
        (&["mark", tmp.path().join("nothing").to_str().unwrap(), "1", "--bookmark"][..], "not a session"),
    ] {
        let out = geist(args);
        assert!(!out.status.success(), "{args:?} was accepted");
        assert!(stderr(&out).contains(why), "{args:?}: {}", stderr(&out));
        assert_eq!(marks(), before, "{args:?} changed the marks");
    }

    // Marks that cannot be read do not keep a session from being shown; they are set aside.
    std::fs::write(dir.join("marks.json"), "{\"version\":1,\"entri").unwrap();
    let out = geist(&["show", dir_arg]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(lines(&out), unmarked);
    assert_eq!(std::fs::read_to_string(dir.join("marks.json.broken")).unwrap(), "{\"version\":1,\"entri");
}

#[test]
fn record_switches_recording_of_a_running_proxy_off_and_on() {
    let tmp = tempfile::tempdir().unwrap();
    let site = origin();
    let mut run = Run::start(tmp.path(), "s", &[]);
    let control = run.control.to_str().unwrap().to_string();
    let status = || serde_json::from_str::<serde_json::Value>(&stdout(&geist(&["status", "--control", &control]))).unwrap();
    assert_eq!(status()["recording"], true);
    assert!(get_through(&run.http, &format!("http://{site}/one"), "").starts_with("HTTP/1.1 200"));
    assert_eq!(run.wait_index(1).len(), 1);

    let out = geist(&["record", "off", "--control", &control]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stdout(&out), "recording off\n");
    assert_eq!(status()["recording"], false);
    // Forwarded and answered as before; nothing of it in the session.
    assert!(get_through(&run.http, &format!("http://{site}/unseen"), "").starts_with("HTTP/1.1 200"));
    assert_eq!(stdout(&geist(&["record", "off", "--control", &control])), "recording off\n");
    let out = geist(&["record", "on", "--control", &control]);
    assert_eq!((out.status.success(), stdout(&out).as_str()), (true, "recording on\n"));
    assert!(get_through(&run.http, &format!("http://{site}/two"), "").starts_with("HTTP/1.1 200"));
    let index = run.wait_index(4);
    assert_eq!(index[1..3], [r#"{"kind":"recording","on":false}"#, r#"{"kind":"recording","on":true}"#]);
    assert!(index[0].contains("\"seq\":1,") && index[0].contains("/one"), "{}", index[0]);
    assert!(index[3].contains("\"seq\":2,") && index[3].contains("/two"), "{}", index[3]);
    assert!(!std::fs::read_to_string(run.session.join("index.jsonl")).unwrap().contains("unseen"));
    // `run` says on its terminal when recording stopped and when it went on.
    run.wait_for_line("/two");
    let printed = run.printed();
    let at = |what: &str| printed.iter().position(|line| line.contains(what)).unwrap_or_else(|| panic!("`run` never printed {what:?}: {printed:#?}"));
    assert!(at("/one") < at("recording off") && at("recording off") < at("recording on") && at("recording on") < at("/two"), "{printed:#?}");
    assert!(!printed.iter().any(|line| line.contains("unseen")), "{printed:#?}");
    // The list has what was recorded, and no trace of the switch.
    assert_eq!(lines(&geist(&["show", run.session.to_str().unwrap()])).len(), 2);

    // Neither on nor off, and nobody to tell.
    assert!(!geist(&["record", "--control", &control]).status.success());
    assert!(!geist(&["record", "maybe", "--control", &control]).status.success());
    let out = geist(&["record", "off", "--control", tmp.path().join("nobody.sock").to_str().unwrap()]);
    assert!(!out.status.success() && stderr(&out).contains("no proxy answers"), "{out:?}");
}

/// A copy of the binary in a directory of its own, where what lies next to it is the test's.
fn geist_alone(dir: &Path) -> PathBuf {
    let copy = dir.join("geist");
    std::fs::copy(env!("CARGO_BIN_EXE_geist"), &copy).unwrap();
    copy
}

#[test]
fn window_starts_the_program_next_to_it_with_the_arguments() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let geist = geist_alone(tmp.path());
    // A stand-in for the window: it says what it was given and how it was called.
    let window = tmp.path().join("geist-window");
    std::fs::write(&window, "#!/bin/sh\necho \"window: $# arguments\"\nfor a in \"$@\"; do echo \"[$a]\"; done\nexit 7\n").unwrap();
    std::fs::set_permissions(&window, std::fs::Permissions::from_mode(0o755)).unwrap();

    let out = Command::new(&geist).args(["window", "/some/session dir", "--control", "/tmp/x.sock", "--scene", "proxy-empty", "--snap", "out.png"]).output().unwrap();
    assert_eq!(
        stdout(&out),
        "window: 7 arguments\n[/some/session dir]\n[--control]\n[/tmp/x.sock]\n[--scene]\n[proxy-empty]\n[--snap]\n[out.png]\n",
        "{out:?}"
    );
    assert_eq!(out.status.code(), Some(7), "the window's exit code is the command's");

    let bare = Command::new(&geist).arg("window").output().unwrap();
    assert_eq!(stdout(&bare), "window: 0 arguments\n", "{bare:?}");
}

#[test]
fn window_without_its_program_says_where_it_should_be() {
    let tmp = tempfile::tempdir().unwrap();
    let geist = geist_alone(tmp.path());
    let out = Command::new(&geist).args(["window", "--scene", "proxy-empty"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let said = stderr(&out);
    assert!(said.contains("geist-window") && said.contains("cargo build -p geist-window"), "{said}");
    // The directory it looked in, as the system names it.
    assert!(said.contains(tmp.path().canonicalize().unwrap().to_str().unwrap()) || said.contains(tmp.path().to_str().unwrap()), "{said}");
}

/// An origin that keeps every request it gets, head and body (by `Content-Length`), as text.
fn keeping_origin() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let kept: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = kept.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let sink = sink.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let (mut request, mut length) = (String::new(), 0usize);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            length = value.trim().parse().unwrap();
                        }
                        request.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0u8; length];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    request.push_str(&String::from_utf8_lossy(&body));
                    sink.lock().unwrap().push(request);
                    if stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, kept)
}

#[test]
fn repeat_and_compose_send_requests_of_the_proxys_own() {
    let tmp = tempfile::tempdir().unwrap();
    let (site, kept) = keeping_origin();
    let run = Run::start(tmp.path(), "s", &[]);
    let control = run.control.to_str().unwrap().to_string();
    let kept = || kept.lock().unwrap().clone();
    let numbers = |out: &Output| lines(out).iter().map(|line| line.trim().parse::<u64>().unwrap_or_else(|_| panic!("not a number: {line:?}"))).collect::<Vec<_>>();

    // What a client sent: exchange 1.
    let mut client = TcpStream::connect(&run.http).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    client
        .write_all(format!("POST http://{site}/one?a=1 HTTP/1.1\r\nHost: {site}\r\nX-Token: abc\r\nX-Gone: 1\r\nContent-Length: 3\r\nConnection: close\r\n\r\nxyz").as_bytes())
        .unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    run.wait_index(1);
    let first = format!("POST /one?a=1 HTTP/1.1\r\nHost: {site}\r\nX-Token: abc\r\nX-Gone: 1\r\nContent-Length: 3\r\n\r\nxyz");
    assert_eq!(kept(), [first.clone()]);

    // `repeat` sends it again and prints the new exchange's number.
    let out = geist(&["repeat", "1", "--control", &control]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(numbers(&out), [2]);
    run.wait_index(2);
    assert_eq!(kept(), [first.clone(), first.clone()]);

    // Several, and waited for: one line each as `show` lists them, when they have ended.
    let out = geist(&["repeat", "1", "--count", "3", "--concurrency", "2", "--delay", "10", "--wait", "--control", &control]);
    assert!(out.status.success(), "{out:?}");
    let listed = lines(&out);
    assert_eq!(listed.len(), 3, "{listed:?}");
    for (line, seq) in listed.iter().zip(3..) {
        assert!(line.trim_start().starts_with(&format!("{seq}  ")) && line.contains("  200  POST  ") && line.contains("/one?a=1"), "{line}");
    }
    assert_eq!(run.index().len(), 5, "--wait came back before the exchanges had ended");
    assert_eq!(kept().len(), 5);

    // `compose --from`: the recorded request with what the flags change, in its place.
    let out = geist(&[
        "compose", "--from", "1", "--method", "PUT", "--url", &format!("http://{site}/two"), "-H", "x-token: changed", "-H", "X-New:1", "--remove-header", "x-gone", "--data", "hello", "--wait",
        "--control", &control,
    ]);
    assert!(out.status.success(), "{out:?}");
    assert!(lines(&out).len() == 1 && lines(&out)[0].contains("  200  PUT  ") && lines(&out)[0].trim_start().starts_with("6  "), "{:?}", lines(&out));
    assert_eq!(kept()[5], format!("PUT /two HTTP/1.1\r\nHost: {site}\r\nx-token: changed\r\nContent-Length: 5\r\nX-New: 1\r\n\r\nhello"));
    let raw: serde_json::Value = serde_json::from_str(&stdout(&geist(&["show", run.session.to_str().unwrap(), "6", "--raw"]))).unwrap();
    assert_eq!((raw["client"].as_str(), raw["method"].as_str(), raw.get("repeat_of")), (Some("compose"), Some("PUT"), None));
    let again: serde_json::Value = serde_json::from_str(&stdout(&geist(&["show", run.session.to_str().unwrap(), "2", "--raw"]))).unwrap();
    assert_eq!((again["client"].as_str(), again["repeat_of"].as_u64()), (Some("repeat"), Some(1)));

    // A body out of a file, bytes as they are.
    let body = tmp.path().join("body.bin");
    std::fs::write(&body, b"from a file").unwrap();
    let out = geist(&["compose", "--from", "1", "--data-file", body.to_str().unwrap(), "--wait", "--control", &control]);
    assert!(out.status.success(), "{out:?}");
    assert!(kept()[6].ends_with("Content-Length: 11\r\n\r\nfrom a file") && kept()[6].starts_with("POST /one?a=1 "), "{}", kept()[6]);

    // `compose --request`: a request written down, as the control socket takes it …
    let file = tmp.path().join("request.json");
    std::fs::write(&file, serde_json::json!({"method": "DELETE", "url": format!("http://{site}/three"), "headers": [["Host", site.to_string()], ["X-File", "1"]]}).to_string()).unwrap();
    let out = geist(&["compose", "--request", file.to_str().unwrap(), "--identity", "plain", "--wait", "--control", &control]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(kept()[7], format!("DELETE /three HTTP/1.1\r\nHost: {site}\r\nX-File: 1\r\n\r\n"));
    // … or the record of an exchange of any session (`show --raw`), its body beside it.
    let record = run.session.join("raw/000001.json");
    let out = geist(&["compose", "--request", record.to_str().unwrap(), "--wait", "--control", &control]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(kept()[8], first);
    // And one made of flags alone.
    let out = geist(&["compose", "--url", &format!("http://{site}/four"), "-H", &format!("Host: {site}"), "--control", &control]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(numbers(&out), [10]);
    run.wait_index(10);
    assert_eq!(kept()[9], format!("GET /four HTTP/1.1\r\nHost: {site}\r\n\r\n"));

    // What cannot be done is said, and nothing is sent.
    let refused = |args: &[&str], what: &[&str]| {
        let out = geist(&[args, &["--control", &control]].concat());
        assert!(!out.status.success(), "{args:?}: {out:?}");
        for what in what {
            assert!(stderr(&out).contains(what), "{args:?}: {}", stderr(&out));
        }
        assert!(stdout(&out).is_empty(), "{args:?}: {}", stdout(&out));
    };
    refused(&["repeat", "99"], &["no exchange 99"]);
    refused(&["repeat", "1", "--count", "1001"], &["1001", "1000"]);
    refused(&["repeat", "1", "--concurrency", "33"], &["32"]);
    refused(&["compose", "--from", "99"], &["no exchange 99"]);
    refused(&["compose", "--from", "1", "--identity", "profile:nope_1"], &["unknown profile", "nope_1"]);
    refused(&["compose", "--from", "1", "--identity", "somebody"], &["mirror:CONN"]);
    refused(&["compose", "--from", "1", "--url", "nowhere"], &["URL", "nowhere"]);
    refused(&["compose", "--from", "1", "-H", "no colon"], &["no colon", "NAME: VALUE"]);
    refused(&["compose", "--request", tmp.path().join("missing.json").to_str().unwrap()], &["missing.json"]);
    refused(&["compose"], &["--from", "--request", "--url"]);
    refused(&["compose", "--from", "1", "--request", file.to_str().unwrap()], &[]);
    refused(&["compose", "--from", "1", "--data", "x", "--data-file", body.to_str().unwrap()], &[]);
    let out = geist(&["repeat", "1", "--control", tmp.path().join("nobody.sock").to_str().unwrap()]);
    assert!(!out.status.success() && stderr(&out).contains("no proxy answers"), "{out:?}");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(kept().len(), 10);
    assert_eq!(run.index().len(), 10);
}

/// `ca serve` on this machine alone: the certificate comes over HTTP, the key does not, and
/// an address on the network is refused without `--lan` before anything is bound. (With
/// `--lan` it is never run here: no test opens a port to the network.)
#[test]
fn ca_serve_hands_out_the_certificate_and_needs_lan_for_the_network() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ca");
    let ca_dir = dir.to_str().unwrap();

    for addr in ["0.0.0.0:0", "[::]:0"] {
        let out = geist(&["ca", "serve", "--listen", addr, "--ca-dir", ca_dir]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(stderr(&out).contains("--lan"), "{out:?}");
    }
    // Nor does it make a CA in passing.
    let out = geist(&["ca", "serve", "--listen", "127.0.0.1:0", "--ca-dir", ca_dir]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains("ca init") && !dir.exists(), "{out:?}");

    assert!(ca_init(&dir).status.success());
    let mut child = Command::new(env!("CARGO_BIN_EXE_geist"))
        .args(["ca", "serve", "--listen", "127.0.0.1:0", "--ca-dir", ca_dir])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Killed whatever happens below.
    struct Kill(Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let out = child.stdout.take().unwrap();
    let mut child = Kill(child);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let addr = loop {
        let line = rx.recv_timeout(Duration::from_secs(20)).expect("`ca serve` never said where it serves");
        if let Some(url) = line.strip_prefix("serving").map(str::trim) {
            break url.trim_start_matches("http://").trim_end_matches('/').to_string();
        }
    };
    assert!(addr.starts_with("127.0.0.1:"), "{addr}");

    let pem = get_through(&addr, &format!("http://{addr}/geist-ca.pem"), "");
    assert!(pem.starts_with("HTTP/1.1 200 "), "{pem}");
    assert!(pem.ends_with(&std::fs::read_to_string(dir.join("ca.pem")).unwrap()), "{pem}");
    let page = get_through(&addr, &format!("http://{addr}/"), "");
    assert!(page.contains("Certificate Trust Settings") && page.contains("geist-ca.mobileconfig"), "{page}");
    for path in ["ca.key", "geist-ca.key"] {
        let answer = get_through(&addr, &format!("http://{addr}/{path}"), "");
        assert!(answer.starts_with("HTTP/1.1 404 ") && !answer.contains("PRIVATE KEY"), "{answer}");
    }

    assert!(Command::new("kill").args(["-INT", &child.0.id().to_string()]).status().unwrap().success());
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "`ca serve` did not exit on SIGINT");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0));
    let mut said = String::new();
    child.0.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    assert!(!said.contains("warning"), "{said}");
}

/// A running proxy answers `http://geist.proxy/` itself.
#[test]
fn a_running_proxy_serves_its_certificate_under_the_magic_host() {
    let tmp = tempfile::tempdir().unwrap();
    let run = Run::start(tmp.path(), "session", &[]);
    let answer = get_through(&run.http, "http://geist.proxy/geist-ca.pem", "");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.ends_with(&std::fs::read_to_string(tmp.path().join("ca").join("ca.pem")).unwrap()), "{answer}");
    let index = run.wait_index(1);
    assert!(index[0].contains("\"host\":\"geist.proxy\"") && index[0].contains("\"status\":200"), "{index:?}");
    // Its status says the system does not point at it: nothing was saved in its directory.
    let status = geist(&["status", "--control", run.control.to_str().unwrap()]);
    assert!(stdout(&status).contains("\"system_proxy\":false"), "{}", stdout(&status));
}

/// `system-proxy status` reads the saved state and nothing else. (`on` and `off` are never
/// run by a test: they would change this machine's network settings.)
#[test]
fn system_proxy_status_reads_the_saved_state_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("config");
    let status = || geist(&["system-proxy", "status", "--ca-dir", dir.to_str().unwrap()]);
    let out = status();
    assert!(out.status.success(), "{out:?}");
    assert!(stdout(&out).starts_with("system proxy off: no saved state in "), "{}", stdout(&out));
    assert!(!dir.exists(), "status made the directory");

    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("system-proxy.json");
    let setting = r#"{"enabled":false,"server":"","port":0,"authenticated":false}"#;
    std::fs::write(
        &file,
        format!(r#"{{"version":1,"http":"127.0.0.1:9999","socks":null,"socks_changed":false,"services":[{{"name":"Wi-Fi","web":{setting},"secure":{setting},"socks":{setting},"bypass":["*.local"]}}]}}"#),
    )
    .unwrap();
    let before = std::fs::read(&file).unwrap();
    let out = status();
    assert!(out.status.success(), "{out:?}");
    assert!(stdout(&out).starts_with("system proxy on: web and secure web proxy 127.0.0.1:9999\n"), "{}", stdout(&out));
    assert!(stdout(&out).contains("Wi-Fi") && stdout(&out).contains(file.to_str().unwrap()), "{}", stdout(&out));
    assert_eq!(std::fs::read(&file).unwrap(), before);

    // A file that is not a saved state is said to be there, not passed over as "off".
    std::fs::write(&file, b"{").unwrap();
    let out = status();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains("cannot be read"), "{out:?}");
}

fn geist_with(args: &[&str], env: &[(&str, &str)], stdin: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_geist"));
    // No editor of the machine's is ever started by a test: only what the test names.
    command.args(args).env_remove("EDITOR").env_remove("VISUAL").envs(env.iter().copied());
    command.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    if let Some(text) = stdin {
        child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

/// An "editor" for `rules edit`: a script that puts `content` into the file it is given.
fn editor_writing(dir: &Path, name: &str, content: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let (script, text) = (dir.join(name), dir.join(format!("{name}.content")));
    std::fs::write(&text, content).unwrap();
    std::fs::write(&script, format!("#!/bin/sh\ncat '{}' > \"$1\"\n", text.display())).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script.to_str().unwrap().to_string()
}

#[test]
fn rules_are_shown_set_and_changed_on_a_running_proxy() {
    let tmp = tempfile::tempdir().unwrap();
    let site = origin();
    let file = tmp.path().join("my-rules.json");
    std::fs::write(&file, r#"{"version":1,"block":[{"match":{"path":"/ads/*"}}]}"#).unwrap();
    let run = Run::start(tmp.path(), "s", &["--rules", file.to_str().unwrap()]);
    let control = run.control.to_str().unwrap().to_string();
    let rules = |args: &[&str]| geist_with(&[&["rules"], args, &["--control", &control]].concat(), &[], None);
    let ok = |args: &[&str]| {
        let out = rules(args);
        assert!(out.status.success(), "rules {args:?}: {}", stderr(&out));
        stdout(&out)
    };
    let shown = || serde_json::from_str::<serde_json::Value>(&ok(&["show"])).unwrap();
    let on_disk = || serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let status = |path: &str| get_through(&run.http, &format!("http://{site}{path}"), "").split(' ').nth(1).unwrap_or("none").to_string();

    // `run` says which rules it runs under, and they are in force.
    let said = run.printed().into_iter().find(|line| line.starts_with("rules ")).expect("no rules line");
    assert!(said.contains(file.to_str().unwrap()) && said.contains("1 switched on"), "{said}");
    assert_eq!((status("/ads/1").as_str(), status("/fine").as_str()), ("403", "200"));

    // `show`: the rule set as the file has it, every field written out.
    let first = shown();
    assert_eq!((&first["version"], &first["block"][0]["action"], &first["block"][0]["match"]["path"], &first["no_caching"]["on"]), (&serde_json::json!(1), &serde_json::json!("403"), &serde_json::json!("/ads/*"), &serde_json::json!(false)));

    // The block list: add, list, remove. Every change is in force at once and in the file.
    assert_eq!(ok(&["block", "add", &format!("{site}/track*"), "--drop"]), format!("block#1  on   drop  {site}/track*\n"));
    assert_eq!(status("/track?id=1"), "none", "a dropped request was answered");
    assert_eq!(on_disk(), shown());
    assert_eq!(ok(&["block", "list"]), format!("block#0  on   403   */ads/*\nblock#1  on   drop  {site}/track*\n"));
    assert_eq!(ok(&["block", "remove", "0"]), "removed block#0  403   */ads/*\n");
    assert_eq!((status("/ads/1").as_str(), status("/track").as_str()), ("200", "none"));
    assert_eq!(ok(&["block", "list"]), format!("block#0  on   drop  {site}/track*\n"));
    let out = rules(&["block", "remove", "5"]);
    assert!(!out.status.success() && stderr(&out).contains("block#5") && stderr(&out).contains("block list"), "{}", stderr(&out));
    let out = rules(&["block", "add", "exa mple.com"]);
    assert!(!out.status.success() && stderr(&out).contains("host"), "{}", stderr(&out));

    // The two switches.
    assert_eq!(ok(&["no-caching", "on"]), "no caching on (every request)\n");
    assert_eq!(ok(&["block-cookies", "on"]), "block cookies on (every request)\n");
    assert_eq!((shown()["no_caching"]["on"].as_bool(), shown()["block_cookies"]["on"].as_bool()), (Some(true), Some(true)));
    let answer = get_through(&run.http, &format!("http://{site}/page"), "Cookie: k=v\r\n");
    assert!(answer.contains("\r\ncache-control: no-cache\r\n") && answer.contains("\r\nexpires: 0\r\n"), "{answer}");
    assert_eq!(ok(&["block-cookies", "off"]), "block cookies off\n");
    assert_eq!(shown()["block_cookies"]["on"], false);

    // The session shows which exchanges a rule touched.
    run.wait_index(6);
    let listed = stdout(&geist(&["show", run.session.to_str().unwrap()]));
    assert!(listed.lines().any(|l| l.contains(" 403 ") && l.ends_with("  rules: block#0")), "{listed}");
    assert!(listed.lines().any(|l| l.contains("/page") && l.ends_with("  rules: no_caching, block_cookies")), "{listed}");
    assert!(listed.lines().find(|l| l.contains("/fine")).is_some_and(|l| !l.contains("rules")), "{listed}");
    assert!(run.printed().iter().any(|l| l.contains("/page") && l.ends_with("  rules: no_caching, block_cookies")), "{:?}", run.printed());

    // `set`: a whole rule set from a file or from standard input; a bad one is refused
    // whole, by the rule's name, and changes nothing.
    let before = shown();
    let bad = tmp.path().join("bad.json");
    std::fs::write(&bad, r#"{"version":1,"block":[{"match":{"path":"/x"}},{"match":{"host":"a.test:80"}}]}"#).unwrap();
    let out = rules(&["set", bad.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("block#1: ") && stderr(&out).contains("port"), "{}", stderr(&out));
    assert_eq!((shown(), on_disk()), (before.clone(), before));
    let out = geist_with(&["rules", "set", "-", "--control", &control], &[], Some(r#"{"version":1,"block":[{"match":{"path":"/stdin"}}]}"#));
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "rules set: 1 switched on\n");
    assert_eq!((status("/stdin").as_str(), status("/track").as_str()), ("403", "200"));

    // `edit`: the rule set goes to the editor, and what it saves is set.
    let editor = editor_writing(tmp.path(), "ed-good", r#"{"version":1,"block":[{"match":{"path":"/edited"}}],"no_caching":{"on":true}}"#);
    let out = geist_with(&["rules", "edit", "--control", &control], &[("EDITOR", &editor)], None);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "rules set: 2 switched on\n");
    assert_eq!((status("/edited").as_str(), status("/stdin").as_str()), ("403", "200"));
    // What the editor leaves that is no rule set is refused; the edit is kept for another try.
    let editor = editor_writing(tmp.path(), "ed-bad", r#"{"version":1,"block":[{"match":{"path":"no-slash"}}]}"#);
    let out = geist_with(&["rules", "edit", "--control", &control], &[("VISUAL", &editor)], None);
    let said = stderr(&out);
    assert!(out.status.code() == Some(1) && said.contains("block#0: ") && said.contains("kept in "), "{said}");
    let kept = PathBuf::from(said.split("kept in ").nth(1).unwrap().split_whitespace().next().unwrap().trim_end_matches([':', '.', ',']));
    assert!(std::fs::read_to_string(&kept).unwrap().contains("no-slash"), "{}", kept.display());
    std::fs::remove_file(&kept).unwrap();
    assert_eq!(status("/edited"), "403", "a refused edit changed the rules");
    // An editor that saves what it was given changes nothing; one that fails sets nothing.
    let out = geist_with(&["rules", "edit", "--control", &control], &[("EDITOR", "true")], None);
    assert!(out.status.success() && stdout(&out) == "no change\n", "{out:?}");
    let out = geist_with(&["rules", "edit", "--control", &control], &[("EDITOR", "false")], None);
    assert!(!out.status.success() && stderr(&out).contains("nothing was set"), "{out:?}");
    // Without an editor named, none is guessed at.
    let out = geist_with(&["rules", "edit", "--control", &control], &[], None);
    assert!(!out.status.success() && stderr(&out).contains("EDITOR"), "{out:?}");
}

#[test]
fn rules_work_on_a_file_without_a_proxy_and_a_bad_file_stops_run() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("conf").join("rules.json");
    let path = file.to_str().unwrap();
    let rules = |args: &[&str]| geist_with(&[&["rules"], args, &["--file", path]].concat(), &[], None);

    // A file that is not there yet is no rules, and is made by the first change.
    let out = rules(&["block", "list"]);
    assert!(out.status.success() && stdout(&out) == "no block rules\n", "{out:?}");
    assert!(!file.exists());
    let out = rules(&["block", "add", "*.ads.example"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "block#0  on   403   *.ads.example\n");
    assert!(rules(&["block", "add", "https://t.example:8443/p/*?id=*", "--drop"]).status.success());
    assert!(rules(&["no-caching", "on"]).status.success());
    let shown: serde_json::Value = serde_json::from_str(&stdout(&rules(&["show"]))).unwrap();
    assert_eq!(shown, serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file).unwrap()).unwrap());
    assert_eq!(shown["block"][1], serde_json::json!({"on": true, "match": {"scheme": "https", "host": "t.example", "port": 8443, "path": "/p/*", "query": "id=*", "method": null}, "action": "drop"}));
    assert_eq!(shown["no_caching"]["on"], true);

    // What cannot be a rule is refused and the file stays as it was.
    let before = std::fs::read(&file).unwrap();
    let out = rules(&["block", "add", "ftp://example.com"]);
    assert!(out.status.code() == Some(1) && stderr(&out).contains("scheme"), "{out:?}");
    let bad = tmp.path().join("bad.json");
    std::fs::write(&bad, r#"{"version":1,"blok":[]}"#).unwrap();
    let out = rules(&["set", bad.to_str().unwrap()]);
    assert!(out.status.code() == Some(1) && stderr(&out).contains("blok"), "{out:?}");
    assert_eq!(std::fs::read(&file).unwrap(), before);

    // With neither a proxy nor a file there is nothing to work on, and the answer says so.
    let nobody = tmp.path().join("nobody.sock");
    let out = geist_with(&["rules", "show", "--control", nobody.to_str().unwrap()], &[], None);
    assert!(out.status.code() == Some(1) && stderr(&out).contains("no proxy answers") && stderr(&out).contains("--file"), "{out:?}");

    // `run` does not start with a rule it cannot apply.
    std::fs::write(&bad, r#"{"version":1,"block":[{"match":{}},{"match":{"scheme":"gopher"}}]}"#).unwrap();
    let out = geist_with(
        &["run", "--listen", "127.0.0.1:0", "--no-socks", "--ca-dir", tmp.path().join("ca").to_str().unwrap(), "--session", tmp.path().join("s").to_str().unwrap(), "--control", tmp.path().join("c.sock").to_str().unwrap(), "--rules", bad.to_str().unwrap()],
        &[],
        None,
    );
    let said = stderr(&out);
    assert!(out.status.code() == Some(1) && said.contains("bad.json") && said.contains("block#1: ") && said.contains("gopher"), "{said}");
    assert!(!tmp.path().join("s").exists(), "a run that did not start left a session");
}

#[test]
fn rewrite_rules_are_added_listed_and_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let (site, kept) = keeping_origin();
    let run = Run::start(tmp.path(), "s", &[]);
    let control = run.control.to_str().unwrap().to_string();
    let rules = |args: &[&str]| geist_with(&[&["rules", "rewrite"], args, &["--control", &control]].concat(), &[], None);
    let ok = |args: &[&str]| {
        let out = rules(args);
        assert!(out.status.success(), "rules rewrite {args:?}: {}", stderr(&out));
        stdout(&out)
    };
    let get = |path: &str| get_through(&run.http, &format!("http://{site}{path}"), "");

    assert_eq!(ok(&["list"]), "no rewrite rules\n");
    // A header of the request, where it leaves.
    let pattern = format!("{site}/api/*");
    assert_eq!(ok(&["add", &pattern, "--request", "--header", "--set", "--name", "X-Env", "--value", "staging"]), format!("rewrite#0  on   {pattern}: request header set X-Env = \"staging\"\n"));
    assert!(get("/api/x").ends_with("ok"));
    assert_eq!(kept.lock().unwrap().last().map(String::as_str), Some(format!("GET /api/x HTTP/1.1\r\nHost: {site}\r\nX-Env: staging\r\n\r\n").as_str()));
    // A body of the response, with a regular expression and its group.
    assert_eq!(ok(&["add", &pattern, "--response", "--body", "--replace", "--find", "o(k)", "--regex", "--value", "$1-changed"]), format!("rewrite#1  on   {pattern}: response body replace /o(k)/ -> \"$1-changed\"\n"));
    let answer = get("/api/x");
    assert!(answer.ends_with("\r\n\r\nk-changed") && answer.to_ascii_lowercase().contains("\r\ncontent-length: 9\r\n"), "{answer}");
    assert!(get("/other").ends_with("\r\n\r\nok"), "a request the pattern is not for was changed");
    assert_eq!(ok(&["add", &pattern, "--request", "--query", "--remove", "--name", "token"]), format!("rewrite#2  on   {pattern}: request query remove token\n"));
    assert_eq!(
        ok(&["list"]),
        format!("rewrite#0  on   {pattern}: request header set X-Env = \"staging\"\nrewrite#1  on   {pattern}: response body replace /o(k)/ -> \"$1-changed\"\nrewrite#2  on   {pattern}: request query remove token\n")
    );
    assert_eq!(ok(&["remove", "0"]), format!("removed rewrite#0  {pattern}: request header set X-Env = \"staging\"\n"));
    assert!(get("/api/y?token=1&z=2").ends_with("k-changed"));
    assert_eq!(kept.lock().unwrap().last().map(String::as_str), Some(format!("GET /api/y?z=2 HTTP/1.1\r\nHost: {site}\r\n\r\n").as_str()));

    // What says too little or too much is refused here; what makes no sense, by the proxy.
    for (args, said) in [
        (&["add", "*", "--header", "--set", "--name", "a", "--value", "b"][..], "--request"),
        (&["add", "*", "--request", "--response", "--header", "--set", "--name", "a", "--value", "b"][..], "--request"),
        (&["add", "*", "--request", "--set", "--name", "a", "--value", "b"][..], "--header"),
        (&["add", "*", "--request", "--header", "--name", "a", "--value", "b"][..], "--set"),
        (&["add", "*", "--request", "--header", "--set", "--add", "--name", "a", "--value", "b"][..], "--set"),
        (&["add", "*", "--response", "--url", "--set", "--value", "http://a.test/"][..], "a response has no URL"),
        (&["add", "*", "--request", "--body", "--replace", "--find", "(", "--regex", "--value", "x"][..], "regular expression"),
        (&["remove", "7"][..], "rewrite#7"),
    ] {
        let out = rules(args);
        assert!(!out.status.success() && stderr(&out).contains(said), "{args:?}: {}", stderr(&out));
    }
    assert_eq!(ok(&["list"]).lines().count(), 2, "a refused rule was kept");

    run.wait_index(4);
    let listed = stdout(&geist(&["show", run.session.to_str().unwrap()]));
    assert!(listed.lines().any(|l| l.contains("/api/y?token=1&z=2") && l.ends_with("  rules: rewrite#1, rewrite#0")), "{listed}");
    let shown = stdout(&geist(&["show", run.session.to_str().unwrap(), "4"]));
    assert!(shown.contains("\n>>> REQUEST AS SENT (") && shown.contains("\n<<< RESPONSE AS DELIVERED (") && shown.contains("\nk-changed\n"), "{shown}");
}

#[test]
fn breakpoints_are_set_and_held_exchanges_listed_resumed_and_aborted() {
    let tmp = tempfile::tempdir().unwrap();
    let (site, kept) = keeping_origin();
    let mut run = Run::start(tmp.path(), "s", &["--breakpoint-timeout", "120"]);
    let control = run.control.to_str().unwrap().to_string();
    let breakpoint = |args: &[&str]| geist_with(&[&["breakpoint"], args, &["--control", &control]].concat(), &[], None);
    let ok = |args: &[&str]| {
        let out = breakpoint(args);
        assert!(out.status.success(), "breakpoint {args:?}: {}", stderr(&out));
        stdout(&out)
    };
    // A request written to the proxy; its answer is read later, on the thread it returns.
    let http = run.http.clone();
    let send = |request: String| {
        let proxy = http.clone();
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(proxy).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer);
            answer
        })
    };
    let get = |path: &str| send(format!("GET http://{site}{path} HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n"));
    let held = |n: usize| {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let listed = ok(&["held"]);
            let lines = if listed == "nothing is held\n" { 0 } else { listed.lines().count() };
            if lines == n {
                return listed;
            }
            assert!(Instant::now() < deadline, "{n} were to be held:\n{listed}");
            std::thread::sleep(Duration::from_millis(30));
        }
    };

    // The rules: at the request unless said otherwise.
    assert_eq!(ok(&["list"]), "no breakpoints\n");
    assert_eq!(ok(&["add", &format!("{site}/pay/*")]), format!("breakpoints#0  on   {site}/pay/*  at the request\n"));
    assert_eq!(ok(&["add", &format!("{site}/page"), "--response"]), format!("breakpoints#1  on   {site}/page  at the response\n"));
    assert_eq!(ok(&["add", &format!("{site}/both"), "--request", "--response"]), format!("breakpoints#2  on   {site}/both  at the request and the response\n"));
    assert_eq!(ok(&["list"]).lines().count(), 3);
    assert_eq!(ok(&["remove", "2"]), format!("removed breakpoints#2  {site}/both  at the request and the response\n"));
    assert_eq!(held(0), "nothing is held\n");

    // A request is held: nothing reaches the site until it is resumed.
    let paying = get("/pay/1?amount=5");
    let listed = held(1);
    assert!(listed.starts_with("1  request   #1  GET ") && listed.contains(&format!("http://{site}/pay/1?amount=5")) && listed.contains("breakpoints#0"), "{listed}");
    assert!(kept.lock().unwrap().is_empty(), "the site saw a request that is held");
    run.wait_for_line("breakpoint 1: exchange 1 is held at its request");
    // As JSON: what an edit is made from.
    let json: serde_json::Value = serde_json::from_str(&ok(&["held", "--json"])).unwrap();
    assert_eq!(json[0]["head"]["method"], "GET");
    assert_eq!((&json[0]["body_b64"], &json[0]["body_length"]), (&serde_json::Value::Null, &serde_json::Value::Null), "a GET holds no body: {json}");
    let edit = tmp.path().join("edit.json");
    std::fs::write(&edit, serde_json::json!({"url": format!("http://{site}/pay/1?amount=1"), "headers": [["Host", site.to_string()], ["X-Edited", "yes"]]}).to_string()).unwrap();
    // An edit that cannot be made says so, and the exchange stays held.
    let wrong = tmp.path().join("wrong.json");
    std::fs::write(&wrong, r#"{"status": 500}"#).unwrap();
    let out = breakpoint(&["resume", "1", "--edit", wrong.to_str().unwrap()]);
    assert!(!out.status.success() && stderr(&out).contains("no status"), "{}", stderr(&out));
    assert_eq!(held(1), listed);
    assert_eq!(ok(&["resume", "1", "--edit", edit.to_str().unwrap()]), "resumed 1 with the edit\n");
    assert!(paying.join().unwrap().ends_with("ok"));
    assert_eq!(kept.lock().unwrap().last().map(String::as_str), Some(format!("GET /pay/1?amount=1 HTTP/1.1\r\nHost: {site}\r\nX-Edited: yes\r\n\r\n").as_str()));

    // A response is held: the site has answered, the client has nothing; then it is aborted.
    let page = get("/page");
    let listed = held(1);
    assert!(listed.starts_with("2  response  #2  200  GET ") && listed.contains("2 bytes"), "{listed}");
    assert_eq!(kept.lock().unwrap().len(), 2);
    assert_eq!(ok(&["abort", "2"]), "aborted 2\n");
    assert_eq!(page.join().unwrap(), "", "an aborted exchange was answered");
    // Resumed as it is; and what is not held cannot be resumed or aborted.
    let paying = get("/pay/2");
    held(1);
    assert_eq!(ok(&["resume", "3"]), "resumed 3\n");
    assert!(paying.join().unwrap().ends_with("ok"));
    for args in [&["resume", "3"][..], &["abort", "9"][..]] {
        let out = breakpoint(args);
        assert!(!out.status.success() && stderr(&out).contains("nothing is held under id"), "{args:?}: {}", stderr(&out));
    }

    run.wait_for_line("breakpoint 1: exchange 1 went on, edited");
    run.wait_for_line("breakpoint 2: exchange 2 was aborted");
    run.wait_for_line("breakpoint 3: exchange 3 went on as it was");
    let listed = stdout(&geist(&["show", run.session.to_str().unwrap()]));
    assert_eq!(listed.lines().count(), 3, "a breakpoint's lines are not exchanges:\n{listed}");
    assert!(listed.lines().next().unwrap().ends_with("  rules: breakpoints#0"), "{listed}");
}

#[test]
fn map_rules_are_added_listed_and_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let site = origin();
    let (other, kept) = keeping_origin();
    let run = Run::start(tmp.path(), "s", &[]);
    let control = run.control.to_str().unwrap().to_string();
    // From inside the directory, so that a path given relative to it can be told apart.
    let here = tmp.path().canonicalize().unwrap();
    let rules = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_geist")).arg("rules").args(args).args(["--control", &control]).current_dir(&here).env_remove("EDITOR").env_remove("VISUAL").stdin(Stdio::null()).output().unwrap()
    };
    let ok = |args: &[&str]| {
        let out = rules(args);
        assert!(out.status.success(), "rules {args:?}: {}", stderr(&out));
        stdout(&out)
    };
    let get = |path: &str| get_through(&run.http, &format!("http://{site}{path}"), "");
    std::fs::create_dir(here.join("files")).unwrap();
    std::fs::write(here.join("files/hello.txt"), "from disk").unwrap();
    std::fs::write(here.join("down.html"), "<p>down</p>").unwrap();
    let dir = here.join("files");
    let (dir, down) = (dir.to_str().unwrap(), here.join("down.html").to_str().unwrap().to_string());

    // Map Local: a directory given relative to where the command runs is kept absolute.
    assert_eq!(ok(&["map-local", "add", &format!("{site}/local/*"), "files"]), format!("map_local#0  on   200  {site}/local/* -> {dir}\n"));
    let answer = get("/local/hello.txt");
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n") && answer.contains("\r\ncontent-type: text/plain; charset=utf-8\r\n") && answer.ends_with("from disk"), "{answer}");
    assert!(get("/local/../down.html").starts_with("HTTP/1.1 403 "), "a path out of the directory was served");
    assert_eq!(ok(&["map-local", "add", &format!("{site}/page"), &down, "--status", "503", "--content-type", "text/html"]), format!("map_local#1  on   503  {site}/page -> {down}  (text/html)\n"));
    let answer = get("/page");
    assert!(answer.starts_with("HTTP/1.1 503 ") && answer.contains("\r\ncontent-type: text/html\r\n") && answer.ends_with("<p>down</p>"), "{answer}");
    assert_eq!(ok(&["map-local", "list"]), format!("map_local#0  on   200  {site}/local/* -> {dir}\nmap_local#1  on   503  {site}/page -> {down}  (text/html)\n"));
    assert_eq!(ok(&["map-local", "remove", "0"]), format!("removed map_local#0  200  {site}/local/* -> {dir}\n"));
    assert!(get("/local/hello.txt").ends_with("ok"), "a removed rule still answered");
    let out = rules(&["map-local", "remove", "4"]);
    assert!(!out.status.success() && stderr(&out).contains("map_local#4"), "{}", stderr(&out));
    let out = rules(&["map-local", "add", "*", "files", "--status", "99"]);
    assert!(!out.status.success() && stderr(&out).contains("status"), "{}", stderr(&out));

    // Map Remote.
    assert_eq!(ok(&["map-remote", "list"]), "no map remote rules\n");
    assert_eq!(ok(&["map-remote", "add", &format!("{site}/api/*"), &format!("http://{other}/v2")]), format!("map_remote#0  on   {site}/api/* -> http://{other}/v2\n"));
    assert!(get("/api/items?x=1").ends_with("ok"));
    assert_eq!(kept.lock().unwrap().last().map(String::as_str), Some(format!("GET /v2/items?x=1 HTTP/1.1\r\nHost: {other}\r\n\r\n").as_str()));
    assert_eq!(ok(&["map-remote", "remove", "0"]), format!("removed map_remote#0  {site}/api/* -> http://{other}/v2\n"));
    assert_eq!(ok(&["map-remote", "add", &format!("{site}/api/*"), &format!("http://{other}"), "--keep-host"]), format!("map_remote#0  on   {site}/api/* -> http://{other}  (keep host)\n"));
    assert!(get("/api/items").ends_with("ok"));
    assert_eq!(kept.lock().unwrap().last().map(String::as_str), Some(format!("GET /api/items HTTP/1.1\r\nHost: {site}\r\n\r\n").as_str()));
    let out = rules(&["map-remote", "add", "*", "ftp://example.com"]);
    assert!(!out.status.success() && stderr(&out).contains("\"to\""), "{}", stderr(&out));
    assert_eq!(kept.lock().unwrap().len(), 2);

    // `show` names the rule on each exchange it touched.
    run.wait_index(6);
    let listed = stdout(&geist(&["show", run.session.to_str().unwrap()]));
    assert!(listed.lines().any(|l| l.contains("/local/hello.txt") && l.ends_with("  rules: map_local#0")), "{listed}");
    assert!(listed.lines().any(|l| l.contains("/api/items?x=1") && l.ends_with("  rules: map_remote#0")), "{listed}");
    let shown = stdout(&geist(&["show", run.session.to_str().unwrap(), "5"]));
    assert!(shown.contains(&format!("\nGET http://{site}/api/items?x=1\n")) && shown.contains(&format!("\nGET http://{other}/v2/items?x=1\n")), "{shown}");
}

/// Reads the one QR code in a greyscale picture, as a phone's camera would (`rqrr`: a
/// decoder that is neither this program's nor its encoder's).
fn qr_decode(width: usize, height: usize, luma: impl Fn(usize, usize) -> u8) -> String {
    let mut image = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma(x, y));
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1, "the decoder found {} codes", grids.len());
    grids[0].decode().expect("the decoder found a code and could not read it").1
}

/// The lines of `text` that are a QR code for a terminal, read back: `ink` is the grey a
/// terminal draws a character in (255 on a dark terminal), its background the opposite.
fn qr_in_terminal(text: &str, ink: u8) -> String {
    let is_code = |line: &&str| !line.is_empty() && line.chars().all(|c| matches!(c, ' ' | '█' | '▀' | '▄'));
    let lines: Vec<Vec<char>> = text.lines().skip_while(|line| !is_code(line)).take_while(is_code).map(|line| line.chars().collect()).collect();
    assert!(lines.len() > 10, "no QR code in {text:?}");
    let (scale, margin) = (4, 6);
    let drawn = |x: usize, y: usize| {
        let (Some(x), Some(y)) = (x.checked_sub(margin), y.checked_sub(margin)) else { return false };
        match lines.get(y / 2).and_then(|line| line.get(x)) {
            Some('█') => true,
            Some('▀') => y % 2 == 0,
            Some('▄') => y % 2 == 1,
            _ => false,
        }
    };
    qr_decode((lines[0].len() + 2 * margin) * scale, (lines.len() * 2 + 2 * margin) * scale, |x, y| if drawn(x / scale, y / scale) { ink } else { 255 - ink })
}

/// The pixels of a PNG as `wireguard peer show --png` writes it (one bit a pixel, rows
/// without a filter), read back as a code.
fn qr_in_png(png: &[u8]) -> String {
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "not a PNG");
    let number = |at: usize| u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
    assert_eq!((number(8), &png[12..16]), (13, &b"IHDR"[..]));
    let (side, at) = (number(16), 33);
    assert_eq!((number(20), &png[24..29], &png[at + 4..at + 8]), (side, &[1u8, 0, 0, 0, 0][..], &b"IDAT"[..]));
    let mut rows = Vec::new();
    flate2::read::ZlibDecoder::new(&png[at + 8..at + 8 + number(at)]).read_to_end(&mut rows).unwrap();
    let stride = side.div_ceil(8);
    assert_eq!(rows.len(), (stride + 1) * side);
    qr_decode(side, side, |x, y| if rows[y * (stride + 1) + 1 + x / 8] & (0x80 >> (x % 8)) != 0 { 255 } else { 0 })
}

#[test]
fn peer_add_list_show_remove_from_the_command_line() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ca");
    let state = dir.join("wireguard.json");
    let (dir_arg, nobody) = (dir.to_str().unwrap().to_string(), tmp.path().join("nobody.sock").to_str().unwrap().to_string());
    // No proxy runs: the commands work on the state file in the configuration directory.
    let wg = |args: &[&str]| geist(&[&["wireguard", "peer"], args, &["--ca-dir", &dir_arg, "--control", &nobody]].concat());
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let private_key = |name: &str| -> String {
        let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
        let peer = json["peers"].as_array().unwrap().iter().find(|peer| peer["name"] == name).unwrap().clone();
        peer["private_key"].as_str().unwrap().to_string()
    };

    let none = wg(&["list"]);
    assert!(none.status.success() && stdout(&none).contains("no devices"), "{none:?}");

    // add: the device's QR code at once, and how to see it again. The key is in the code
    // and nowhere else in what is printed.
    let added = wg(&["add", "iPhone", "--wireguard-host", "192.0.2.10"]);
    assert!(added.status.success(), "{added:?}");
    let said = stdout(&added);
    assert!(said.contains("iPhone") && said.contains("10.77.0.2") && said.contains("wireguard peer show iPhone --qr"), "{said}");
    assert!(said.contains("192.0.2.10:51820"), "the endpoint the profile names is not said: {said}");
    let key = private_key("iPhone");
    assert!(!said.contains(&key) && !stderr(&added).contains(&key), "the private key was printed as text");
    assert_eq!((mode(&dir), mode(&state)), (0o700, 0o600));
    let profile = qr_in_terminal(&said, 255);
    assert_eq!(
        profile,
        format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n\n[Peer]\nPublicKey = {}\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
            profile.lines().find_map(|line| line.strip_prefix("PublicKey = ")).unwrap()
        )
    );

    // show: the profile as text; --qr the code (and for a light terminal the other way
    // round); --png a file nobody else can read.
    let shown = wg(&["show", "iPhone", "--wireguard-host", "192.0.2.10"]);
    assert_eq!((shown.status.success(), stdout(&shown)), (true, profile.clone()), "{shown:?}");
    let code = wg(&["show", "iPhone", "--qr", "--wireguard-host", "192.0.2.10"]);
    assert_eq!(qr_in_terminal(&stdout(&code), 255), profile);
    assert!(!stdout(&code).contains(&key));
    let inverted = wg(&["show", "iPhone", "--qr", "--invert", "--wireguard-host", "192.0.2.10"]);
    assert_eq!(qr_in_terminal(&stdout(&inverted), 0), profile);
    assert_ne!(stdout(&inverted), stdout(&code));
    let png = tmp.path().join("iphone.png");
    // (Also when something others can read is there already.)
    std::fs::write(&png, b"old").unwrap();
    std::fs::set_permissions(&png, std::fs::Permissions::from_mode(0o644)).unwrap();
    let written = wg(&["show", "iPhone", "--png", png.to_str().unwrap(), "--wireguard-host", "192.0.2.10"]);
    assert!(written.status.success() && stdout(&written).contains(png.to_str().unwrap()), "{written:?}");
    assert_eq!(mode(&png), 0o600);
    assert_eq!(qr_in_png(&std::fs::read(&png).unwrap()), profile);
    // Another host and port for the same device: the profile names them, the key is the same.
    let elsewhere = stdout(&wg(&["show", "iPhone", "--wireguard-host", "vpn.example.test:4500"]));
    assert_eq!(elsewhere, profile.replace("192.0.2.10:51820", "vpn.example.test:4500"));

    // list: every device with its address.
    assert!(wg(&["add", "Pixel 9", "--wireguard-host", "192.0.2.10"]).status.success());
    let listed = stdout(&wg(&["list"]));
    let rows: Vec<&str> = listed.lines().filter(|line| line.contains("10.77.0.")).collect();
    assert_eq!(rows.len(), 2, "{listed}");
    assert!(rows[0].contains("iPhone") && rows[0].contains("10.77.0.2") && rows[1].contains("Pixel 9") && rows[1].contains("10.77.0.3"), "{listed}");
    assert!(!listed.contains(&key) && !listed.contains(&private_key("Pixel 9")));

    // Names: one to thirty-two of letters, digits, space, `.`, `_` and `-`, each once.
    for bad in ["iPhone", "", "a/b", "tab\there", "caf\u{e9}", &"x".repeat(33)] {
        let refused = wg(&["add", bad]);
        assert_eq!(refused.status.code(), Some(1), "{bad:?}: {refused:?}");
        assert!(stdout(&refused).is_empty() && !stderr(&refused).is_empty(), "{bad:?}: {refused:?}");
    }
    assert_eq!(stdout(&wg(&["list"])), listed, "a refused name changed the devices");

    // remove: gone from the list, and from the file; a second time there is nobody.
    let removed = wg(&["remove", "iPhone"]);
    assert!(removed.status.success() && stdout(&removed).contains("iPhone"), "{removed:?}");
    let listed = stdout(&wg(&["list"]));
    assert!(!listed.contains("iPhone") && listed.contains("Pixel 9"), "{listed}");
    assert!(!std::fs::read_to_string(&state).unwrap().contains(&key));
    for gone in [wg(&["remove", "iPhone"]), wg(&["show", "iPhone"]), wg(&["show", "iPhone", "--qr"])] {
        assert_eq!(gone.status.code(), Some(1), "{gone:?}");
        assert!(stderr(&gone).contains("no device named"), "{gone:?}");
    }
    // --qr and --png are one or the other; --invert is for --qr.
    assert_eq!(wg(&["show", "Pixel 9", "--qr", "--png", "x.png"]).status.code(), Some(2));
    assert_eq!(wg(&["show", "Pixel 9", "--invert"]).status.code(), Some(2));
}

#[test]
fn peers_of_a_running_proxy_are_changed_through_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ca");
    let dir_arg = dir.to_str().unwrap().to_string();
    // WireGuard on this machine only, for the test; devices are told another host.
    let mut run = Run::start(tmp.path(), "s", &["--wireguard", "127.0.0.1:0", "--wireguard-host", "192.0.2.10"]);
    let control = run.control.to_str().unwrap().to_string();
    // Said where it listens (not on the network: nothing to warn about) and what devices are told.
    let line = run.wait_for_line("wireguard");
    assert!(line.contains("127.0.0.1:") && line.contains("UDP") && line.contains("192.0.2.10"), "{line}");
    let status = || serde_json::from_str::<serde_json::Value>(&stdout(&geist(&["status", "--control", &control]))).unwrap();
    let port = status()["wireguard"]["addr"].as_str().unwrap().rsplit(':').next().unwrap().to_string();
    assert!(port != "0" && line.contains(&format!("127.0.0.1:{port}")), "{line}");
    assert_eq!(status()["wireguard"]["peers"], serde_json::json!([]));
    let wg = |args: &[&str]| geist(&[&["wireguard", "peer"], args, &["--ca-dir", &dir_arg, "--control", &control]].concat());

    // A device that is added is one the running proxy answers from that moment on: it
    // was told, not the file behind its back.
    let added = wg(&["add", "iPad"]);
    assert!(added.status.success(), "{added:?}");
    assert_eq!(status()["wireguard"]["peers"][0]["name"], "iPad", "the running proxy does not know the device");
    // Its profile names the host the proxy was started with and the port it is bound to.
    let profile = stdout(&wg(&["show", "iPad"]));
    assert!(profile.contains(&format!("Endpoint = 192.0.2.10:{port}\n")) && profile.starts_with("[Interface]\nPrivateKey = "), "{profile}");
    assert_eq!(qr_in_terminal(&stdout(&added), 255), profile);
    assert_eq!(qr_in_terminal(&stdout(&wg(&["show", "iPad", "--qr"])), 255), profile);
    // `status` never has it: no key of the profile's is in it.
    let said = status().to_string();
    for line in profile.lines().filter_map(|line| line.strip_prefix("PrivateKey = ").or(line.strip_prefix("PublicKey = "))) {
        assert!(!said.contains(line), "a key in {said}");
    }
    let listed = stdout(&wg(&["list"]));
    assert!(listed.contains("iPad") && listed.contains("10.77.0.2") && listed.contains("never"), "{listed}");
    // The same name again is refused by the proxy, and said as it says it.
    let again = wg(&["add", "iPad"]);
    assert!(!again.status.success() && stderr(&again).contains("already"), "{again:?}");

    // Removed: the proxy has no such peer any more.
    assert!(wg(&["remove", "iPad"]).status.success());
    assert_eq!(status()["wireguard"]["peers"], serde_json::json!([]));
    assert!(stderr(&wg(&["show", "iPad"])).contains("no device named"));

    // Another configuration directory is other devices: the running proxy is not asked.
    let other = tmp.path().join("other");
    let elsewhere = geist(&["wireguard", "peer", "add", "Pixel", "--ca-dir", other.to_str().unwrap(), "--control", &control, "--wireguard-host", "192.0.2.77"]);
    assert!(elsewhere.status.success() && other.join("wireguard.json").is_file(), "{elsewhere:?}");
    assert_eq!(status()["wireguard"]["peers"], serde_json::json!([]));

    assert!(geist(&["stop", "--control", &control]).status.success());
    assert_eq!(run.wait_exit().code(), Some(0));
    // A run that opens WireGuard to the network says so, before anything else.
    let refused = geist(&["run", "--wireguard-host", "192.0.2.10"]);
    assert_eq!(refused.status.code(), Some(2), "--wireguard-host without --wireguard: {refused:?}");
}

/// A fake browser for `browser launch`: a fake `Chromium.app` whose program is a shell
/// script that writes down its arguments and its environment and stays until SIGTERM (a
/// minute at most). **No real browser is ever started by these tests.** Returns the script;
/// what it writes is beside it.
fn fake_browser(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let app = dir.join("fake browser").join("Chromium.app");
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
        "#!/bin/sh\nhere=$(cd \"$(dirname \"$0\")\" && pwd)\ntrap 'echo term > \"$here/term\"; exit 0' TERM\nenv > \"$here/env\"\necho $$ > \"$here/pid\"\n\
         printf '%s\\n' \"$@\" > \"$here/argv.tmp\" && mv \"$here/argv.tmp\" \"$here/argv\"\ni=0\nwhile [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    script
}

/// What the fake browser beside `script` wrote into `name`, once it has (ten seconds at most).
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

/// `browser launch` has the running proxy start the browser with the recipe (here a fake),
/// `browser status` says it runs, `browser quit` sends it SIGTERM; `--h3-all` and
/// `--h3-hosts` exclude each other.
#[test]
fn browser_launch_status_and_quit_through_the_running_proxy() {
    let tmp = tempfile::tempdir().unwrap();
    let mut run = Run::start(tmp.path(), "session", &[]);
    let control = run.control.to_str().unwrap().to_string();
    let script = fake_browser(tmp.path());
    let port = run.http.rsplit(':').next().unwrap().to_string();

    let out = geist(&["browser", "launch", "--chrome", script.to_str().unwrap(), "--h3-hosts", "Video.Example.com,www.example.org", "--control", &control, "https://video.example.com/"]);
    assert!(out.status.success(), "{out:?}");
    let said = stdout(&out);
    for part in [&format!("through      127.0.0.1:{port} (TCP and UDP"), "http/3       real behaviour: HTTP/3 for video.example.com, www.example.org", "cleartext", "geist browser quit"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let argv: Vec<String> = written_by(&script, "argv").lines().map(str::to_string).collect();
    let profile = tmp.path().join("ca").join("browser-profile");
    for arg in [
        format!("--user-data-dir={}", profile.display()),
        format!("--host-resolver-rules=MAP * 127.0.0.1:{port}, EXCLUDE localhost"),
        "--origin-to-force-quic-on=video.example.com:1,www.example.org:1".to_string(),
        "--no-proxy-server".to_string(),
        "https://video.example.com/".to_string(),
    ] {
        assert!(argv.contains(&arg), "{arg}: {argv:#?}");
    }
    assert!(argv.iter().any(|arg| arg.starts_with("--ignore-certificate-errors-spki-list=") && arg.len() > 60), "{argv:#?}");
    assert!(written_by(&script, "env").lines().any(|line| line == format!("BREAKPAD_DUMP_LOCATION={}", profile.join("Crashpad").display())));
    let pid: u32 = written_by(&script, "pid").trim().parse().unwrap();

    let status = geist(&["browser", "status", "--control", &control]);
    let status: serde_json::Value = serde_json::from_str(stdout(&status).trim()).unwrap();
    assert_eq!(status["running"]["pid"], pid, "{status}");
    // Asked once more while it runs: refused, in the proxy's words.
    let again = geist(&["browser", "launch", "--chrome", script.to_str().unwrap(), "--control", &control]);
    assert!(!again.status.success() && stderr(&again).contains(&format!("pid {pid}")), "{again:?}");

    let quit = geist(&["browser", "quit", "--control", &control]);
    assert!(quit.status.success(), "{quit:?}");
    assert!(stdout(&quit).contains(&format!("pid {pid}: ended on SIGTERM")), "{}", stdout(&quit));
    assert_eq!(written_by(&script, "term"), "term\n");

    let both = geist(&["browser", "launch", "--h3-all", "--h3-hosts", "a.example", "--control", &control]);
    assert!(!both.status.success() && stderr(&both).contains("cannot be used with"), "{both:?}");
    assert!(geist(&["stop", "--control", &control]).status.success());
    assert_eq!(run.wait_exit().code(), Some(0));
}

/// Whether process `pid` is there and not a zombie.
fn process_alive(pid: u32) -> bool {
    Command::new("/bin/ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().is_ok_and(|out| {
        let stat = String::from_utf8_lossy(&out.stdout);
        out.status.success() && !stat.trim().is_empty() && !stat.trim().starts_with('Z')
    })
}

/// Whether process `pid` is gone, waiting up to three seconds for it.
fn process_gone(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while process_alive(pid) {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// A proxy that is killed (`kill -9`) leaves its browser running. The next proxy on the same
/// configuration directory ends that browser before it launches its own, and says so: two
/// browsers on one profile would be one (Chrome hands the second one's window to the first)
/// going to a proxy that is gone.
#[test]
fn a_launch_after_the_proxy_was_killed_ends_the_browser_it_left() {
    let tmp = tempfile::tempdir().unwrap();
    let mut first = Run::start(tmp.path(), "session", &[]);
    let control = first.control.to_str().unwrap().to_string();
    let (old, new) = (fake_browser(&tmp.path().join("old")), fake_browser(&tmp.path().join("new")));
    // Whatever happens, nothing of the fakes is left running.
    let cleanup = || {
        for script in [&old, &new] {
            if let Ok(pid) = std::fs::read_to_string(script.with_file_name("pid")) {
                let _ = Command::new("/bin/kill").args(["-9", pid.trim()]).output();
            }
        }
    };
    let launched = geist(&["browser", "launch", "--chrome", old.to_str().unwrap(), "--control", &control]);
    assert!(launched.status.success(), "{launched:?}");
    let old_pid: u32 = written_by(&old, "pid").trim().parse().unwrap();
    // Killed: nothing of the proxy's own quitting runs.
    first.child.kill().unwrap();
    first.child.wait().unwrap();
    assert!(process_alive(old_pid), "the browser went with the proxy");

    let mut second = Run::start(tmp.path(), "session2", &[]);
    let out = geist(&["browser", "launch", "--chrome", new.to_str().unwrap(), "--control", &control]);
    let ended = process_gone(old_pid);
    if !ended || !out.status.success() {
        cleanup();
    }
    assert!(out.status.success(), "{out:?}");
    assert!(ended, "the browser the killed proxy left still runs beside the new one: {}", stdout(&out));
    assert_eq!(written_by(&old, "term"), "term\n", "it was not sent SIGTERM first");
    assert!(stdout(&out).contains(&format!("pid {old_pid}")), "the launch did not say it ended it: {}", stdout(&out));
    let new_pid: u32 = written_by(&new, "pid").trim().parse().unwrap();
    assert!(geist(&["browser", "quit", "--control", &control]).status.success());
    assert!(process_gone(new_pid));
    cleanup();
    assert!(geist(&["stop", "--control", &control]).status.success());
    assert_eq!(second.wait_exit().code(), Some(0));
}

#[test]
fn rules_throttle_sets_a_preset_or_numbers_of_ones_own() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("rules.json");
    let path = file.to_str().unwrap();
    let throttle = |args: &[&str]| geist_with(&[&["rules", "throttle"], args, &["--file", path]].concat(), &[], None);
    let shown = || serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file).unwrap()).unwrap()["throttle"].clone();

    // One of Chrome DevTools' presets, for every host.
    let out = throttle(&["slow-4g"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "throttle on: Slow 4G as Chrome DevTools defines it (1440 kbit/s down, 675 kbit/s up, 562.5 ms latency), for every host, each connection its own\n");
    assert_eq!(shown(), serde_json::json!({"on": true, "preset": "slow-4g", "down_kbps": 0, "up_kbps": 0, "latency_ms": 0, "match": [], "per_host": false}));
    // Numbers of one's own, for some hosts, a host's connections together.
    let out = throttle(&["custom", "--down", "1600", "--up", "750", "--latency", "150", "--only", "*.shop.example", "--only", "api.example.org:8443", "--per-host"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "throttle on: 1600 kbit/s down, 750 kbit/s up, 150 ms latency, for what matches *.shop.example or api.example.org:8443, shared by the connections to a host\n");
    assert_eq!(
        shown(),
        serde_json::json!({"on": true, "preset": null, "down_kbps": 1600, "up_kbps": 750, "latency_ms": 150, "per_host": true,
            "match": [{"scheme": null, "host": "*.shop.example", "port": null, "path": null, "query": null, "method": null}, {"scheme": null, "host": "api.example.org", "port": 8443, "path": null, "query": null, "method": null}]})
    );
    // Off keeps what it was; on brings it back.
    assert_eq!(stdout(&throttle(&["off"])), "throttle off\n");
    assert_eq!((shown()["on"].clone(), shown()["down_kbps"].clone()), (serde_json::json!(false), serde_json::json!(1600)));
    assert!(stdout(&throttle(&["on", "--every-host", "--per-connection"])).starts_with("throttle on: 1600 kbit/s down, 750 kbit/s up, 150 ms latency, for every host, each connection its own"));
    // What cannot be is refused, by its name, and nothing changes.
    let before = std::fs::read(&file).unwrap();
    let out = throttle(&["custom", "--down", "99999999999"]);
    assert!(out.status.code() == Some(1) && stderr(&out).contains("throttle: down_kbps"), "{out:?}");
    let out = throttle(&["dsl"]);
    assert!(!out.status.success() && stderr(&out).contains("dsl"), "{out:?}");
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[test]
fn rules_dns_adds_lists_and_removes_spoofed_names() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("rules.json");
    let path = file.to_str().unwrap();
    let dns = |args: &[&str]| geist_with(&[&["rules", "dns"], args, &["--file", path]].concat(), &[], None);
    let ok = |args: &[&str]| {
        let out = dns(args);
        assert!(out.status.success(), "rules dns {args:?}: {}", stderr(&out));
        stdout(&out)
    };
    assert_eq!(ok(&["list"]), "no dns rules\n");
    assert_eq!(ok(&["add", "*.shop.example", "127.0.0.1"]), "dns#0  on   *.shop.example → 127.0.0.1\n");
    assert_eq!(ok(&["add", "api.example", "other.host.example"]), "dns#1  on   api.example → other.host.example\n");
    assert_eq!(ok(&["list"]), "dns#0  on   *.shop.example → 127.0.0.1\ndns#1  on   api.example → other.host.example\n");
    let shown: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(shown["dns"], serde_json::json!([{"on": true, "host": "*.shop.example", "to": "127.0.0.1"}, {"on": true, "host": "api.example", "to": "other.host.example"}]));
    // What cannot be is refused by its id, and nothing changes.
    let before = std::fs::read(&file).unwrap();
    let out = dns(&["add", "10.0.0.1", "127.0.0.1"]);
    assert!(out.status.code() == Some(1) && stderr(&out).contains("dns#2: ") && stderr(&out).contains("address"), "{out:?}");
    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert_eq!(ok(&["remove", "0"]), "removed dns#0  *.shop.example → 127.0.0.1\n");
    assert_eq!(ok(&["list"]), "dns#0  on   api.example → other.host.example\n");
    let out = dns(&["remove", "5"]);
    assert!(!out.status.success() && stderr(&out).contains("there is no dns#5"), "{out:?}");
}

#[test]
fn export_har_and_import_har_work_on_session_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    let compressed = fixture_session(&dir);
    let session = dir.to_str().unwrap();

    // The whole session to standard output: HAR 1.2, its exchanges (the tunnel is none).
    let out = geist(&["export", "har", session]);
    assert!(out.status.success(), "{}", stderr(&out));
    let har: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((har["log"]["version"].as_str(), har["log"]["creator"]["name"].as_str()), (Some("1.2"), Some("Geist")));
    let entries = har["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.iter().map(|e| e["request"]["url"].as_str().unwrap()).collect::<Vec<_>>(), ["https://shop.test/api/cart?x=1", "http://other.test/page"]);
    assert_eq!(entries[0]["response"]["content"]["text"], r#"{"item":"needle-in-json"}"#);
    // Some of them, by number, into a file; the count on standard error.
    let file = tmp.path().join("one.har");
    let out = geist(&["export", "har", session, "2", "-o", file.to_str().unwrap()]);
    assert!(out.status.success() && out.stdout.is_empty(), "{out:?}");
    assert!(stderr(&out).contains("1 exchange") && stderr(&out).contains("one.har"), "{}", stderr(&out));
    let one: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(one["log"]["entries"][0]["_geist"]["seq"], 2);
    // A number the session does not have, or a tunnel's, is refused.
    let out = geist(&["export", "har", session, "3"]);
    assert!(!out.status.success() && stderr(&out).contains("3"), "{out:?}");
    // A file that is there is replaced by one that is the user's alone (it holds cookies
    // and passwords), whatever its permissions were; an export that fails leaves it as it
    // was, and nothing beside it.
    use std::os::unix::fs::PermissionsExt as _;
    let there = tmp.path().join("there.har");
    std::fs::write(&there, b"what was there").unwrap();
    std::fs::set_permissions(&there, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = geist(&["export", "har", session, "99", "-o", there.to_str().unwrap()]);
    assert!(!out.status.success() && stderr(&out).contains("99"), "{out:?}");
    assert_eq!(std::fs::read(&there).unwrap(), b"what was there", "a failed export changed the file that was there");
    assert_eq!(std::fs::metadata(&there).unwrap().permissions().mode() & 0o777, 0o644);
    let out = geist(&["export", "har", session, "2", "-o", there.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::metadata(&there).unwrap().permissions().mode() & 0o777, 0o600, "the HAR kept the permissions of the file it replaced");
    let beside: Vec<String> = std::fs::read_dir(tmp.path()).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).filter(|name| name.contains("there")).collect();
    assert_eq!(beside, ["there.har"]);

    // Read back in: a new session, said where; read-only, as `show` reads any.
    let all = tmp.path().join("all.har");
    std::fs::write(&all, serde_json::to_vec(&har).unwrap()).unwrap();
    let back = tmp.path().join("imported");
    let out = geist(&["import", "har", all.to_str().unwrap(), "-o", back.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("2 exchanges") && stdout(&out).contains(back.to_str().unwrap()), "{}", stdout(&out));
    let listed = stdout(&geist(&["show", back.to_str().unwrap()]));
    assert!(listed.contains("https://shop.test") || listed.contains("shop.test  /api/cart?x=1"), "{listed}");
    assert_eq!(std::fs::read(back.join("raw/000001.res")).unwrap(), compressed, "the body as it came, byte for byte");
    // Not into a directory that holds something.
    let out = geist(&["import", "har", all.to_str().unwrap(), "-o", dir.to_str().unwrap()]);
    assert!(!out.status.success() && stderr(&out).contains("session"), "{out:?}");
}

#[test]
fn export_curl_prints_what_the_window_copies() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("s");
    fixture_session(&dir);
    let reader = geist_core::session::Session::open(&dir).unwrap();
    for seq in [1, 2] {
        let out = geist(&["export", "curl", dir.to_str().unwrap(), &seq.to_string()]);
        assert!(out.status.success(), "{}", stderr(&out));
        // The core's rendering, which the window's "Copy as cURL" copies.
        let made = geist_core::curl::export(&reader, seq).unwrap();
        assert_eq!(stdout(&out), format!("{}\n", made.command));
        assert_eq!(stderr(&out), made.note.map(|note| format!("{note}\n")).unwrap_or_default());
    }
    assert_eq!(stdout(&geist(&["export", "curl", dir.to_str().unwrap(), "1"])), "curl -X 'POST' 'https://shop.test/api/cart?x=1' \\\n  --http1.1 \\\n  -H 'Host: shop.test' \\\n  -H 'X-Token: secret-abc' \\\n  -H 'Content-Type:' \\\n  --data-raw '{\"a\":1}'\n");
    let out = geist(&["export", "curl", dir.to_str().unwrap(), "3"]);
    assert!(!out.status.success() && stderr(&out).contains("3"), "{out:?}");
}
