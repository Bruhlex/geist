//! The control socket: status, stop, attach.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpStream, UnixStream};
use geist_core::{Control, Proxy};

use common::{origin_raw_h1, raw_exchange, start_proxy};

struct ControlClient {
    lines: Lines<BufReader<OwnedReadHalf>>,
    write: OwnedWriteHalf,
}

impl ControlClient {
    async fn connect(path: &Path) -> ControlClient {
        let (read, write) = UnixStream::connect(path).await.unwrap().into_split();
        ControlClient { lines: BufReader::new(read).lines(), write }
    }

    async fn send(&mut self, line: &str) {
        self.write.write_all(format!("{line}\n").as_bytes()).await.unwrap();
    }

    async fn line(&mut self) -> Option<String> {
        tokio::time::timeout(Duration::from_secs(10), self.lines.next_line()).await.expect("the control socket is silent").unwrap()
    }

    async fn ask(&mut self, line: &str) -> serde_json::Value {
        self.send(line).await;
        serde_json::from_str(&self.line().await.expect("closed without a reply")).unwrap()
    }
}

/// `status` says where the Data API of the run is, when it has one.
#[tokio::test(flavor = "multi_thread")]
async fn status_names_the_data_api() {
    let mut path = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
        cfg.api = Some("127.0.0.1:0".parse().unwrap());
    })
    .await;
    let api = proxy.running().api_addr().expect("the API was asked for");
    let status = ControlClient::connect(&path).await.ask(r#"{"cmd":"status"}"#).await;
    assert_eq!(status["api"], format!("http://{api}").as_str(), "{status}");
}

/// A proxy with a control socket inside its temporary directory.
async fn controlled() -> (common::TestProxy, PathBuf) {
    let mut path = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
        cfg.socks = Some("127.0.0.1:0".parse().unwrap());
    })
    .await;
    (proxy, path)
}

async fn get(proxy: &common::TestProxy, origin: &common::RawOrigin, path: &str) {
    let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url(path), origin.authority());
    assert_eq!(raw_exchange(proxy.addr, "GET", request.as_bytes()).await.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn status_reports_listeners_session_and_count() {
    let origin = origin_raw_h1();
    let (proxy, path) = controlled().await;
    assert_eq!(proxy.running().control_path(), Some(path.as_path()));
    let mut control = ControlClient::connect(&path).await;

    let status = control.ask(r#"{"cmd":"status"}"#).await;
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["pid"], std::process::id());
    assert_eq!(status["http"], proxy.addr.to_string().as_str());
    assert_eq!(status["socks"], proxy.running().socks_addr().unwrap().to_string().as_str());
    assert_eq!(status["session"], proxy.session_dir().to_str().unwrap());
    assert_eq!(status["exchanges"], 0);
    assert_eq!(status["upstream"], "mirror");
    // No Data API was asked for.
    assert!(status.as_object().unwrap().contains_key("api") && status["api"].is_null(), "{status}");

    get(&proxy, &origin, "/a").await;
    get(&proxy, &origin, "/b").await;
    proxy.entries(2).await;
    // The same connection answers again.
    assert_eq!(control.ask(r#"{"cmd":"status"}"#).await["exchanges"], 2);

    // Without a SOCKS port it says so.
    let mut path = PathBuf::new();
    let plain = start_proxy(|cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
    })
    .await;
    let status = ControlClient::connect(&path).await.ask(r#"{"cmd":"status"}"#).await;
    assert!(status["socks"].is_null(), "{status}");
    drop(plain);
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_streams_index_lines_as_they_are_written() {
    let origin = origin_raw_h1();
    let (proxy, path) = controlled().await;
    let mut control = ControlClient::connect(&path).await;
    assert_eq!(control.ask(r#"{"cmd":"attach"}"#).await, serde_json::json!({"ok": true}));

    get(&proxy, &origin, "/first").await;
    // A client has its answer a moment before the exchange's line is written: without this
    // wait the second request can begin before the first one's line is there.
    proxy.entries(1).await;
    get(&proxy, &origin, "/second").await;
    // Two lines per exchange: one when it begins, one when it ends.
    let mut received = Vec::new();
    for _ in 0..4 {
        received.push(control.line().await.unwrap());
    }
    proxy.entries(2).await;
    let index = std::fs::read_to_string(proxy.session_dir().join("index.jsonl")).unwrap();
    assert_eq!(received, index.lines().collect::<Vec<_>>());
    let kinds: Vec<String> = received
        .iter()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(kinds, ["begin", "http", "begin", "http"]);
    assert!(received[1].contains("/first") && received[3].contains("/second"));
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_closes_listeners_and_removes_the_socket() {
    let origin = origin_raw_h1();
    let (proxy, path) = controlled().await;
    get(&proxy, &origin, "/before").await;
    let socks = proxy.running().socks_addr().unwrap();

    // A request the site never answers is in flight when the proxy is stopped.
    let mut hanging = proxy.connect().await;
    hanging.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/hang"), origin.authority()).as_bytes()).await.unwrap();
    for _ in 0..200 {
        if origin.seen().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(origin.seen().len(), 2);

    let mut control = ControlClient::connect(&path).await;
    assert_eq!(control.ask(r#"{"cmd":"stop"}"#).await, serde_json::json!({"ok": true}));
    tokio::time::timeout(Duration::from_secs(10), proxy.running().stopped()).await.expect("the proxy did not stop");

    assert!(TcpStream::connect(proxy.addr).await.is_err(), "the HTTP port still accepts");
    assert!(TcpStream::connect(socks).await.is_err(), "the SOCKS port still accepts");
    assert!(!path.exists(), "the socket file is still there");
    // The exchange in flight was written, as incomplete; its client was let go.
    let entries = proxy.reader().entries().unwrap();
    assert_eq!(entries.len(), 2, "{entries:#?}");
    assert_eq!(entries[1].json["incomplete"], true, "{}", entries[1].line);
    assert!(entries[1].json["url"].as_str().unwrap().ends_with("/hang"));
    assert!(common::read_to_close(&mut hanging).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_command_is_an_error_reply() {
    let (_proxy, path) = controlled().await;
    let mut control = ControlClient::connect(&path).await;
    let wanted = serde_json::json!({"ok": false, "error": "unknown command"});
    assert_eq!(control.ask(r#"{"cmd":"dance"}"#).await, wanted);
    assert_eq!(control.ask("not json").await, wanted);
    assert_eq!(control.ask(r#"{"no":"cmd"}"#).await, wanted);
    // And it still answers the ones it knows.
    assert_eq!(control.ask(r#"{"cmd":"status"}"#).await["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_control_socket_is_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("c.sock");
    // What a killed proxy leaves behind: the file, and nobody listening on it.
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    assert!(std::os::unix::net::UnixStream::connect(&path).is_err());

    let mut cfg = common::test_config(tmp.path());
    cfg.control = Control::At(path.clone());
    let running = Proxy::start(cfg).await.unwrap();
    let status = ControlClient::connect(&path).await.ask(r#"{"cmd":"status"}"#).await;
    assert_eq!(status["http"], running.http_addr().to_string().as_str());
    running.stop().await;
    assert!(!path.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn second_proxy_on_the_same_port_is_refused() {
    let (proxy, path) = controlled().await;
    let other = tempfile::tempdir().unwrap();
    let mut cfg = common::test_config(other.path());
    cfg.control = Control::At(path.clone());
    let error = match Proxy::start(cfg).await {
        Ok(_) => panic!("a second proxy started on a control socket that is in use"),
        Err(e) => e.to_string(),
    };
    assert!(error.contains("a proxy is already running on this port"), "{error}");
    // The refused start left nothing behind and did not disturb the first.
    assert!(!other.path().join("session").exists());
    assert_eq!(ControlClient::connect(&path).await.ask(r#"{"cmd":"status"}"#).await["http"], proxy.addr.to_string().as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn control_socket_is_private() {
    let (_proxy, path) = controlled().await;
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_blocking_client_speaks_the_same_protocol() {
    let origin = origin_raw_h1();
    let (proxy, path) = controlled().await;
    let asked = path.clone();
    let status = tokio::task::spawn_blocking(move || geist_core::control::request(&asked, "status")).await.unwrap().unwrap();
    assert_eq!(status["http"], proxy.addr.to_string().as_str());

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let attached = path.clone();
    std::thread::spawn(move || {
        let _ = geist_core::control::attach(&attached, |line| tx.send(line.to_string()).is_ok());
    });
    // Attached once the socket has answered; a line written before that is not expected.
    tokio::time::sleep(Duration::from_millis(300)).await;
    get(&proxy, &origin, "/seen").await;
    let line = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
    assert!(line.contains("/seen"), "{line}");

    let missing = proxy.tmp.path().join("none.sock");
    let error = geist_core::control::request(&missing, "status").unwrap_err().to_string();
    assert!(error.contains("no proxy answers"), "{error}");
}

#[test]
fn default_socket_path_is_short_and_per_port() {
    let path = geist_core::control::default_control_path(9999);
    assert!(path.ends_with("geist-9999.sock"), "{}", path.display());
    assert!(path.as_os_str().len() <= 103, "{}", path.display());
    assert!(!path.starts_with("/tmp/") && !path.starts_with("/private/tmp/"), "not in a directory every user can write to: {}", path.display());
    assert_ne!(path, geist_core::control::default_control_path(9998));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_proxy_closes_its_listeners_and_socket() {
    let (mut proxy, path) = controlled().await;
    let addr = proxy.addr;
    drop(proxy.running.take());
    for _ in 0..200 {
        if TcpStream::connect(addr).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(TcpStream::connect(addr).await.is_err(), "the HTTP port still accepts");
    assert!(!path.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_control_path_that_is_not_a_socket_is_never_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("notes.txt");
    std::fs::write(&path, b"somebody's file").unwrap();

    let mut cfg = common::test_config(tmp.path());
    cfg.control = Control::At(path.clone());
    let error = Proxy::start(cfg).await.err().expect("started on top of a regular file").to_string();
    assert!(error.contains("not a socket"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), b"somebody's file");
    // And nothing was started on the side: no session directory was left behind.
    assert!(!tmp.path().join("session").exists());

    // A directory, and a link to a file, are left alone as well.
    let dir = tmp.path().join("d");
    std::fs::create_dir(&dir).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    for other in [&dir, &link] {
        let mut cfg = common::test_config(tmp.path());
        cfg.control = Control::At(other.clone());
        assert!(Proxy::start(cfg).await.is_err());
        assert!(std::fs::symlink_metadata(other).is_ok());
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"somebody's file");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answer_to_stop_comes_when_the_proxy_has_stopped() {
    let origin = origin_raw_h1();
    let (proxy, path) = controlled().await;
    // A request in flight, so that stopping has something to write.
    let mut hanging = proxy.connect().await;
    hanging.write_all(format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/hang"), origin.authority()).as_bytes()).await.unwrap();
    for _ in 0..200 {
        if origin.seen().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let mut control = ControlClient::connect(&path).await;
    assert_eq!(control.ask(r#"{"cmd":"stop"}"#).await, serde_json::json!({"ok": true}));
    // No waiting here: whoever has the answer may rely on all of this.
    assert!(!path.exists(), "answered `ok` with the socket file still there");
    assert!(TcpStream::connect(proxy.addr).await.is_err(), "answered `ok` with the HTTP port still open");
    let entries = proxy.reader().entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].json.get("unfinished").is_none(), "answered `ok` before the exchange in flight was written: {}", entries[0].line);
    assert_eq!(entries[0].json["incomplete"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_that_fails_makes_no_certificate_authority() {
    let tmp = tempfile::tempdir().unwrap();
    // The port is taken.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cfg = common::test_config(tmp.path());
    cfg.listen = taken.local_addr().unwrap();
    let error = Proxy::start(cfg).await.err().expect("started on a port that is in use").to_string();
    assert!(error.contains("cannot listen"), "{error}");
    assert!(!tmp.path().join("ca").exists(), "a CA was made for a proxy that never ran");
    assert!(!tmp.path().join("session").exists());

    // The session directory cannot be used.
    std::fs::create_dir(tmp.path().join("session")).unwrap();
    std::fs::write(tmp.path().join("session/notes.txt"), b"x").unwrap();
    assert!(Proxy::start(common::test_config(tmp.path())).await.is_err());
    assert!(!tmp.path().join("ca").exists(), "a CA was made for a proxy that never ran");
}

#[tokio::test(flavor = "multi_thread")]
async fn status_names_the_upstream_proxy_without_its_password() {
    let mut path = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
        // Nothing is sent to it: no client connects in this test.
        cfg.upstream.proxy = Some("socks5://someone:s3cret@127.0.0.1:1".to_string());
    })
    .await;
    let status = ControlClient::connect(&path).await.ask(r#"{"cmd":"status"}"#).await;
    assert_eq!(status["upstream"], "mirror via socks5://127.0.0.1:1", "{status}");
    assert!(!status.to_string().contains("s3cret"));
    drop(proxy);
}

/// Every file of a session with its content, the index apart.
fn session_files(dir: &Path) -> (std::collections::BTreeMap<String, Vec<u8>>, Vec<String>) {
    fn walk(root: &Path, dir: &Path, files: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, files);
            } else if let Ok(content) = std::fs::read(&path) {
                // (A file that is gone by now was a temporary one, renamed to its name.)
                files.insert(path.strip_prefix(root).unwrap().to_string_lossy().into_owned(), content);
            }
        }
    }
    let mut files = std::collections::BTreeMap::new();
    walk(dir, dir, &mut files);
    let index = String::from_utf8(files.remove("index.jsonl").unwrap()).unwrap();
    (files, index.lines().map(str::to_string).collect())
}

/// One of everything the proxy records, through the proxy at `proxy`, each checked to have
/// reached its site and to have been answered: a plain request on the proxy port, a
/// request over intercepted TLS (HTTP/1), one over HTTP/2, a WebSocket with a frame each
/// way, and a tunnel that is passed through unread.
async fn one_of_everything(proxy: &common::TestProxy, plain: &common::RawOrigin, tls: &common::TlsOrigin, echo: &common::EchoOrigin, tag: &str) {
    use tokio::io::AsyncReadExt;
    // Plain HTTP on the proxy port.
    get(proxy, plain, &format!("/plain-{tag}")).await;
    assert!(plain.seen().iter().any(|seen| seen.target == format!("/plain-{tag}")));

    // TLS that is read, HTTP/1.
    let tunnel = common::connect_through(proxy.addr, &tls.authority()).await;
    let mut io = BufReader::new(common::tls_connect(tunnel, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap());
    io.write_all(format!("POST /tls-{tag} HTTP/1.1\r\nHost: {}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody", tls.authority()).as_bytes()).await.unwrap();
    let answer = common::read_response(&mut io, "POST").await.unwrap();
    assert_eq!((answer.status, answer.body.as_slice()), (200, &b"ok"[..]));
    drop(io);

    // HTTP/2, by a client of its own.
    let client = common::proxied_client(&format!("http://{}", proxy.addr), &proxy.ca_pem(), true);
    let answer = client.get(tls.url(&format!("/h2-{tag}"))).send().await.unwrap();
    assert_eq!((answer.status().as_u16(), answer.version()), (200, wreq::Version::HTTP_2));
    assert_eq!(answer.bytes().await.unwrap().as_ref(), b"ok");
    drop(client);
    for path in [format!("/tls-{tag}"), format!("/h2-{tag}")] {
        assert!(tls.seen().iter().any(|seen| seen.target == path), "{path} did not reach the site");
    }

    // A WebSocket: the upgrade, then a frame that the site sends back.
    let mut ws = proxy.connect().await;
    let upgrade = format!(
        "GET http://{0}/ws-{tag} HTTP/1.1\r\nHost: {0}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        echo.addr
    );
    ws.write_all(upgrade.as_bytes()).await.unwrap();
    assert_eq!(common::read_response_head(&mut ws).await.unwrap().0.status, 101);
    // A text frame "hello", masked with a key of zeros.
    let frame = [&[0x81u8, 0x85, 0, 0, 0, 0][..], b"hello"].concat();
    ws.write_all(&frame).await.unwrap();
    let mut back = vec![0u8; frame.len()];
    tokio::time::timeout(Duration::from_secs(10), ws.read_exact(&mut back)).await.expect("the frame did not come back").unwrap();
    assert_eq!(back, frame);
    assert!(echo.heads().iter().any(|head| head.contains(&format!("/ws-{tag} "))));
    drop(ws);

    // A tunnel the proxy does not read: something that is neither TLS nor HTTP.
    let mut raw = common::connect_through(proxy.addr, &echo.addr.to_string()).await;
    raw.write_all(b"\x00\x01neither\r\n\r\n").await.unwrap();
    // The echo origin reads a request head and gives up on this one: the tunnel closes.
    let _ = tokio::time::timeout(Duration::from_secs(10), common::read_to_close(&mut raw)).await.expect("the tunnel did not end");
    drop(raw);
}

/// With recording off the proxy is a proxy and nothing else: everything is forwarded and
/// answered, and the session gains one line that says recording stopped — no exchange, no
/// tunnel, no connection, no WebSocket frame, no file of any kind, and no number is used up.
#[tokio::test(flavor = "multi_thread")]
async fn record_off_forwards_but_writes_nothing_and_on_resumes() {
    let (plain, tls, echo) = (origin_raw_h1(), common::origin_tls(&["h2", "http/1.1"]), common::origin_upgrade_echo(false));
    let mut path = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
        cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone());
    })
    .await;
    let dir = proxy.session_dir();
    let mut control = ControlClient::connect(&path).await;
    assert_eq!(control.ask(r#"{"cmd":"status"}"#).await["recording"], true);
    assert!(proxy.running().session().recording());

    // A client that keeps one HTTP/2 connection through all of it, as a browser does:
    // connection 1, recorded, and open while recording is off.
    let keep = common::proxied_client(&format!("http://{}", proxy.addr), &proxy.ca_pem(), true);
    let kept = |tag: &'static str| {
        let request = keep.get(tls.url(&format!("/kept-{tag}"))).header("cookie", format!("session=secret-{tag}"));
        async move {
            let answer = request.send().await.unwrap();
            assert_eq!(answer.status().as_u16(), 200);
            assert_eq!(answer.bytes().await.unwrap().as_ref(), b"ok");
        }
    };
    kept("first").await;
    assert!(tls.seen().iter().any(|seen| seen.target == "/kept-first"));

    // While recording: one of everything, so that what follows has something to differ from.
    one_of_everything(&proxy, &plain, &tls, &echo, "first").await;
    // Five exchanges and a tunnel, all ended; every connection's record closed but the kept one's.
    let entries = proxy.entries(6).await;
    assert_eq!(entries.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6]);
    let closed = |dir: &Path| {
        let reader = geist_core::session::Session::open(dir).unwrap();
        let ids = reader.connections().unwrap();
        let ended = ids.iter().all(|id| *id == 1 || serde_json::from_str::<serde_json::Value>(&reader.connection_json(*id).unwrap()).is_ok_and(|r| !r["end"].is_null()));
        ended.then_some(ids)
    };
    let settled = |dir: std::path::PathBuf| async move {
        // Quiet: the same files with the same content twice in a row, every record ended.
        let mut last = None;
        for _ in 0..400 {
            let now = session_files(&dir);
            if closed(&dir).is_some() && last.as_ref() == Some(&now) {
                return now;
            }
            last = Some(now);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the session never came to rest");
    };
    let (files_before, index_before) = settled(dir.clone()).await;
    assert_eq!(closed(&dir).unwrap(), [1, 2, 3, 4, 5, 6]);
    assert!(files_before.contains_key("raw/ws/000005.jsonl"), "{:?}", files_before.keys());
    let events_before = String::from_utf8(files_before["raw/conn/000001.events.jsonl"].clone()).unwrap();
    assert!(events_before.contains("/kept-first") && events_before.contains("secret-first"), "the kept connection's frames are logged while recording");
    let mut attached = ControlClient::connect(&path).await;
    assert_eq!(attached.ask(r#"{"cmd":"attach"}"#).await["ok"], true);

    // Off.
    assert_eq!(control.ask(r#"{"cmd":"record","on":false}"#).await, serde_json::json!({"ok": true, "recording": false}));
    let status = control.ask(r#"{"cmd":"status"}"#).await;
assert_eq!((status["recording"].as_bool(), status["exchanges"].as_u64()), (Some(false), Some(6)), "{status}");
    assert!(!proxy.running().session().recording());
    // Saying it again says nothing new.
    assert_eq!(control.ask(r#"{"cmd":"record","on":false}"#).await["recording"], false);

    // Everything is forwarded as before (the helper checks every answer and every site)...
    one_of_everything(&proxy, &plain, &tls, &echo, "off").await;
    one_of_everything(&proxy, &plain, &tls, &echo, "off-again").await;
    // ...on a connection that is recorded as well: its frames are those of an exchange
    // that is not, and are not logged.
    kept("off").await;
    assert!(tls.seen().iter().any(|seen| seen.target == "/kept-off" && seen.header("cookie") == Some(&b"session=secret-off"[..])));
    // ...as the same requests: what the site was sent does not depend on the switch.
    let heads = |tag: &str| -> Vec<String> {
        let path = format!("/plain-{tag}");
        plain.seen().iter().filter(|seen| seen.target == path).map(|seen| String::from_utf8_lossy(&seen.head).replace(&path, "/plain")).collect()
    };
    assert_eq!(heads("off"), heads("first"));
    // ...and the session has one line more and is otherwise what it was, byte for byte.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (files_off, index_off) = settled(dir.clone()).await;
    assert_eq!(files_off.keys().collect::<Vec<_>>(), files_before.keys().collect::<Vec<_>>(), "files were made while recording was off");
    assert!(files_off == files_before, "files were changed while recording was off");
    assert_eq!(index_off[..index_before.len()], index_before[..]);
    assert_eq!(index_off[index_before.len()..], [r#"{"kind":"recording","on":false}"#], "the index gained more than the line that says recording stopped");
    assert_eq!(attached.line().await.as_deref(), Some(r#"{"kind":"recording","on":false}"#));
    assert_eq!(control.ask(r#"{"cmd":"status"}"#).await["exchanges"], 6);
    assert_eq!(proxy.reader().entries().unwrap().len(), 6);

    // On again: recorded from here, with the numbers that follow, none used up meanwhile.
    assert_eq!(control.ask(r#"{"cmd":"record","on":true}"#).await, serde_json::json!({"ok": true, "recording": true}));
    assert_eq!(attached.line().await.as_deref(), Some(r#"{"kind":"recording","on":true}"#));
    assert_eq!(control.ask(r#"{"cmd":"status"}"#).await["recording"], true);
    kept("second").await;
    one_of_everything(&proxy, &plain, &tls, &echo, "second").await;
    let entries = proxy.entries(12).await;
    assert_eq!(entries.iter().map(|e| e.seq).collect::<Vec<_>>(), (1..=12).collect::<Vec<u64>>());
    let urls: Vec<&str> = entries.iter().filter_map(|e| e.json["url"].as_str()).collect();
    assert_eq!(urls.iter().filter(|url| url.contains("-second")).count(), 5, "{urls:?}");
    assert!(!urls.iter().any(|url| url.contains("-off")), "{urls:?}");
    let (files_on, index_on) = settled(dir.clone()).await;
    assert_eq!(closed(&dir).unwrap(), (1..=11).collect::<Vec<u64>>());
    for file in ["raw/ws/000011.jsonl", "raw/conn/000008.events.jsonl", "tls/000011.txt", "http/000007.txt", "raw/000010.json"] {
        assert!(files_on.contains_key(file), "no {file}: {:?}", files_on.keys());
    }
    // The kept connection is the one it was, and its log has a hole where recording was
    // off, which it tells of: nothing of the request in between is anywhere in the session.
    assert_eq!((entries[6].json["url"].as_str().map(|url| url.ends_with("/kept-second")), entries[6].json["conn"].as_u64()), (Some(true), Some(1)), "{}", entries[6].line);
    let events: Vec<serde_json::Value> = proxy.reader().connection_events(1).unwrap();
    let gaps: Vec<&serde_json::Value> = events.iter().filter(|event| event["kind"] == "gap").collect();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(gaps[0]["events"].as_u64().unwrap() >= 2 && gaps[0]["why"] == "recording was off", "{}", gaps[0]);
    let events_on = String::from_utf8(files_on["raw/conn/000001.events.jsonl"].clone()).unwrap();
    assert!(events_on.starts_with(&events_before) && events_on.contains("/kept-second"), "the log is what it was, and goes on");
    for (name, content) in &files_on {
        let text = String::from_utf8_lossy(content);
        assert!(!text.contains("kept-off") && !text.contains("secret-off"), "{name} has what passed while recording was off");
    }
    assert!(!index_on.iter().any(|line| line.contains("-off")));
    assert_eq!(index_on.iter().filter(|line| line.contains(r#""kind":"recording""#)).count(), 2);

    // A command that does not say which way is refused, and changes nothing.
    for bad in [r#"{"cmd":"record"}"#, r#"{"cmd":"record","on":"off"}"#, r#"{"cmd":"record","on":0}"#] {
        let reply = control.ask(bad).await;
        assert_eq!(reply["ok"], false, "{bad}: {reply}");
        assert!(reply["error"].as_str().unwrap().contains("on"), "{reply}");
    }
    assert!(proxy.running().session().recording());

    // The blocking client, as the command line uses it.
    let blocking = path.clone();
    let reply = tokio::task::spawn_blocking(move || geist_core::control::request_json(&blocking, &serde_json::json!({"cmd": "record", "on": false}))).await.unwrap().unwrap();
    assert_eq!(reply, serde_json::json!({"ok": true, "recording": false}));
    assert!(!proxy.running().session().recording());
}

/// `status` says whether the system's proxy settings point at this proxy, as far as the
/// saved state beside its CA says. The system is not asked, and nothing here sets anything:
/// the state is a file written by hand.
#[tokio::test(flavor = "multi_thread")]
async fn status_says_whether_the_system_points_at_this_proxy() {
    use geist_core::sysproxy::{ProxySetting, STATE_FILE, Saved, ServiceState};
    let (proxy, path) = controlled().await;
    let mut control = ControlClient::connect(&path).await;
    assert_eq!(control.ask(r#"{"cmd":"status"}"#).await["system_proxy"], false);

    let none = || ProxySetting { enabled: false, server: String::new(), port: 0, authenticated: false };
    let mut saved = Saved {
        version: 1,
        http: proxy.addr,
        socks: None,
        socks_changed: false,
        services: vec![ServiceState { name: "Wi-Fi".into(), web: none(), secure: none(), socks: none(), bypass: vec![] }],
    };
    let file = proxy.tmp.path().join("ca").join(STATE_FILE);
    std::fs::write(&file, serde_json::to_string(&saved).unwrap()).unwrap();
    assert_eq!(control.ask(r#"{"cmd":"status"}"#).await["system_proxy"], true);

    // Pointed at another proxy's port: not this one.
    saved.http.set_port(if proxy.addr.port() == 1 { 2 } else { 1 });
    std::fs::write(&file, serde_json::to_string(&saved).unwrap()).unwrap();
    assert_eq!(control.ask(r#"{"cmd":"status"}"#).await["system_proxy"], false);
    std::fs::write(&file, b"not json").unwrap();
    let status = control.ask(r#"{"cmd":"status"}"#).await;
    assert_eq!((&status["system_proxy"], &status["ok"]), (&serde_json::json!(false), &serde_json::json!(true)));
}
