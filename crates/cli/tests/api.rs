//! The Data API from the command line: `run --api` and `api SESSION_DIR…`. Loopback only,
//! free ports only.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn geist(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_geist")).args(args).output().unwrap()
}

/// The binary as a child process, with what it printed so far.
struct Started {
    child: Child,
    printed: Arc<Mutex<Vec<String>>>,
}

impl Started {
    fn start(args: &[&str]) -> Started {
        let mut child = Command::new(env!("CARGO_BIN_EXE_geist")).args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let printed: Arc<Mutex<Vec<String>>> = Arc::default();
        let (sink, out) = (printed.clone(), child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                sink.lock().unwrap().push(line);
            }
        });
        Started { child, printed }
    }

    fn printed(&self) -> Vec<String> {
        self.printed.lock().unwrap().clone()
    }

    /// The first printed line beginning with `what`. Panics after twenty seconds.
    fn wait_for_line(&mut self, what: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(line) = self.printed().into_iter().find(|l| l.starts_with(what)) {
                return line;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                let mut stderr = String::new();
                let _ = self.child.stderr.take().unwrap().read_to_string(&mut stderr);
                panic!("exited ({status}) before printing {what:?}: {stderr}");
            }
            assert!(Instant::now() < deadline, "never printed {what:?}; so far: {:?}", self.printed());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn interrupt_and_wait(&mut self) -> Option<i32> {
        assert!(Command::new("kill").args(["-INT", &self.child.id().to_string()]).status().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(Instant::now() < deadline, "did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `GET path` at `http://127.0.0.1:port`; status and JSON.
fn get(authority: &str, path: &str) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(authority).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    stream.write_all(format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\n\r\n").as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no head in {answer:?}"));
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body:?}")))
}

/// A stored session with `n` exchanges, made through the library.
fn stored_session(dir: &Path, n: usize) {
    use geist_core::http1::Header;
    use geist_core::session::{ExchangeMeta, Outcome, Session};
    let session = Session::create(dir).unwrap();
    for i in 0..n {
        let mut record = session
            .begin(ExchangeMeta {
                client: "127.0.0.1:50000".to_string(),
                host: "stored.test".to_string(),
                method: "GET".to_string(),
                url: format!("https://stored.test/{i}"),
                proto: "HTTP/1.1".to_string(),
                upstream: "profile:chrome_149".to_string(),
                req_headers: vec![Header::new("Host", b"stored.test")],
                req_headers_normalised: false,
                req_head_raw: None,
                conn: None,
                stream: None,
            })
            .unwrap();
        record.response_head(200, vec![]);
        record.response_body(b"stored").unwrap();
        record.finish(Outcome::Complete).unwrap();
    }
}

/// `data api     http://127.0.0.1:PORT` → `127.0.0.1:PORT`.
fn authority_of(line: &str) -> String {
    let url = line.split_whitespace().last().unwrap();
    let authority = url.strip_prefix("http://").unwrap_or_else(|| panic!("no URL in {line:?}"));
    assert!(authority.starts_with("127.0.0.1:") && !authority.ends_with(":0"), "{line}");
    authority.to_string()
}

#[test]
fn run_with_api_serves_the_running_session_and_says_where() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
    let common = ["run", "--listen", "127.0.0.1:0", "--no-socks"];
    let mut run = Started::start(&[&common[..], &["--ca-dir", &dir("ca"), "--session", &dir("recording"), "--control", &dir("c.sock"), "--api", "0"]].concat());
    let line = run.wait_for_line("data api ");
    let authority = authority_of(&line);
    assert_eq!(line, format!("data api     http://{authority}"));
    let (status, sessions) = get(&authority, "/sessions");
    assert_eq!((status, &sessions), (200, &serde_json::json!([{"id": "recording", "name": "recording", "entryIds": []}])));
    assert_eq!(get(&authority, "/sessions/active/entries"), (200, serde_json::json!([])));
    assert_eq!(get(&authority, "/sessions/active/entries/active").0, 404);

    // It stops with the proxy.
    assert!(geist(&["stop", "--control", &dir("c.sock")]).status.success());
    assert!(TcpStream::connect(&authority).is_err(), "the Data API outlived `stop`");

    // Not asked for, not there.
    let mut quiet = Started::start(&[&common[..], &["--ca-dir", &dir("ca"), "--session", &dir("quiet"), "--control", &dir("q.sock")]].concat());
    quiet.wait_for_line("ca ");
    assert!(!quiet.printed().iter().any(|line| line.contains("data api")), "{:?}", quiet.printed());
}

#[test]
fn api_serves_stored_sessions_until_interrupted() {
    let tmp = tempfile::tempdir().unwrap();
    let (first, second) = (tmp.path().join("first"), tmp.path().join("second"));
    stored_session(&first, 2);
    stored_session(&second, 1);
    let mut api = Started::start(&["api", "--port", "0", first.to_str().unwrap(), second.to_str().unwrap()]);
    let authority = authority_of(&api.wait_for_line("data api "));
    // Which sessions, under which ids; the last is `active`.
    let printed = api.printed().join("\n");
    assert!(printed.contains("first") && printed.contains("second") && printed.contains("active"), "{printed}");

    let (status, sessions) = get(&authority, "/sessions");
    assert_eq!(status, 200);
    assert_eq!(sessions, serde_json::json!([{"id": "first", "name": "first", "entryIds": ["000001", "000002"]}, {"id": "second", "name": "second", "entryIds": ["000001"]}]));
    assert_eq!(get(&authority, "/sessions/active").1["id"], "second");
    let (status, entry) = get(&authority, "/sessions/first/entries/2");
    assert_eq!((status, entry["url"].as_str(), entry["response"]["body"].as_str()), (200, Some("https://stored.test/1"), Some("c3RvcmVk")));
    // Nothing was written into the sessions it serves.
    assert!(!first.join("raw/000003.json").exists());

    assert_eq!(api.interrupt_and_wait(), Some(0));
    assert!(TcpStream::connect(&authority).is_err());
}

#[test]
fn api_says_what_it_cannot_serve() {
    let tmp = tempfile::tempdir().unwrap();
    // No session named.
    let out = geist(&["api"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    // Not a session.
    let out = geist(&["api", "--port", "0", tmp.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a session"), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    // No way to open it to the network: a port is all that can be chosen.
    let dir = tmp.path().join("s");
    stored_session(&dir, 1);
    for flag in ["--listen", "--lan", "--bind", "--host"] {
        let out = geist(&["api", flag, "0.0.0.0:0", dir.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2), "{flag}: {out:?}");
    }
    let out = geist(&["run", "--api", "0.0.0.0:7777"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}
