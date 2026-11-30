//! The bridge: the WebSocket a Chrome extension connects to, with a test client standing in
//! for the extension. Nothing here starts a browser.

mod common;

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use geist_core::{Control, Proxy, bridge, control};

use common::{origin_raw_h1, origin_tls, proxied_client, raw_exchange, start_proxy, test_config};

/// An extension id as Chrome makes them: 32 letters from `a` to `p`.
const ORIGIN: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
const REFUSAL: &str = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A proxy with a bridge and a control socket inside its temporary directory.
async fn bridged(configure: impl FnOnce(&mut bridge::Options)) -> (common::TestProxy, PathBuf, SocketAddr) {
    let mut path = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
        let mut options = bridge::Options::at("127.0.0.1:0".parse().unwrap());
        configure(&mut options);
        cfg.bridge = Some(options);
    })
    .await;
    let addr = proxy.running().bridge_addr().expect("the bridge was asked for");
    (proxy, path, addr)
}

fn token_of(proxy: &common::TestProxy) -> String {
    std::fs::read_to_string(bridge::token_path(&proxy.tmp.path().join("ca"))).unwrap().trim().to_string()
}

/// Asks the proxy over its control socket, off the runtime's threads.
async fn ask(path: &Path, command: Value) -> Value {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || control::request_json(&path, &command).unwrap()).await.unwrap()
}

/// What stands in for the extension: a WebSocket client made by hand.
struct Ext {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    /// The challenge the bridge sent this connection first.
    challenge: String,
}

/// What came of asking for the upgrade: the connection, or every byte the bridge answered.
async fn upgrade(addr: SocketAddr, host: &str, origin: Option<&str>) -> Result<Ext, String> {
    let (r, mut w) = TcpStream::connect(addr).await.unwrap().into_split();
    let origin = origin.map(|origin| format!("Origin: {origin}\r\n")).unwrap_or_default();
    let head = format!(
        "GET /bridge HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{origin}\r\n"
    );
    w.write_all(head.as_bytes()).await.unwrap();
    let mut r = BufReader::new(r);
    let mut answer = String::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line)).await.expect("the bridge is silent").unwrap();
        answer.push_str(&line);
        if n == 0 || line == "\r\n" {
            break;
        }
    }
    if answer.starts_with("HTTP/1.1 101 ") {
        assert!(answer.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), "{answer}");
        return Ok(Ext { r, w, challenge: String::new() });
    }
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), r.read_to_end(&mut rest)).await;
    Err(answer + &String::from_utf8_lossy(&rest))
}

fn frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    let mask = if masked { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => out.push(mask | n as u8),
        n if n < 65536 => {
            out.push(mask | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(mask | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    if masked {
        let key = [0x11u8, 0x22, 0x33, 0x44];
        out.extend_from_slice(&key);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        out.extend_from_slice(payload);
    }
    out
}

impl Ext {
    /// Upgraded, and the bridge's challenge read: the first thing it says.
    async fn connect(addr: SocketAddr) -> Ext {
        let mut ext = upgrade(addr, &addr.to_string(), Some(ORIGIN)).await.expect("the upgrade was refused");
        let first = ext.recv().await.expect("the bridge sent no challenge");
        let challenge = first["challenge"].as_str().unwrap_or_else(|| panic!("the first message is no challenge: {first}"));
        assert!(challenge.len() == 64 && challenge.bytes().all(|b| b.is_ascii_hexdigit()), "{first}");
        assert_eq!(first.as_object().unwrap().len(), 1, "the challenge and nothing else: {first}");
        ext.challenge = challenge.to_string();
        ext
    }

    /// Connected and paired, as the profile `profile`.
    async fn paired(addr: SocketAddr, token: &str, profile: &str) -> Ext {
        let mut ext = Ext::connect(addr).await;
        let welcome = ext.hello(token, profile).await.expect("the bridge closed instead of answering the hello");
        assert_eq!(welcome["ok"], true, "{welcome}");
        ext
    }

    async fn send(&mut self, value: &Value) {
        self.w.write_all(&frame(1, value.to_string().as_bytes(), true)).await.unwrap();
    }

    /// The hello, proving `token`, and what the bridge said to it (`None`: it hung up).
    async fn hello(&mut self, token: &str, profile: &str) -> Option<Value> {
        self.hello_kept(token, profile).await.1
    }

    /// The hello as [`Ext::hello`], and the hello itself: what a program listening on the
    /// way would have captured.
    async fn hello_kept(&mut self, token: &str, profile: &str) -> (Value, Option<Value>) {
        // A nonce is good once.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let nonce = &format!("{:032x}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        let mac = bridge::proof(token, "client", &[&self.challenge, nonce, profile]);
        let hello = json!({"hello": 2, "nonce": nonce, "mac": mac, "profile": profile, "browser": "Chrome 149"});
        self.send(&hello).await;
        let Some(welcome) = self.recv().await else { return (hello, None) };
        // The bridge proves in turn that it has the token, for this challenge and this nonce:
        // the extension obeys nobody else.
        assert_eq!(welcome["mac"], bridge::proof(token, "server", &[&self.challenge, nonce]).as_str(), "{welcome}");
        (hello, Some(welcome))
    }

    /// The next frame: its opcode and payload. `None` when the connection ended.
    async fn frame(&mut self) -> Option<(u8, Vec<u8>)> {
        let read = async {
            let mut head = [0u8; 2];
            self.r.read_exact(&mut head).await.ok()?;
            assert_eq!(head[1] & 0x80, 0, "a server must not mask");
            let len = match head[1] & 0x7f {
                126 => {
                    let mut len = [0u8; 2];
                    self.r.read_exact(&mut len).await.ok()?;
                    u64::from(u16::from_be_bytes(len))
                }
                127 => {
                    let mut len = [0u8; 8];
                    self.r.read_exact(&mut len).await.ok()?;
                    u64::from_be_bytes(len)
                }
                n => u64::from(n),
            };
            let mut payload = vec![0u8; len as usize];
            self.r.read_exact(&mut payload).await.ok()?;
            Some((head[0] & 0x0f, payload))
        };
        tokio::time::timeout(Duration::from_secs(10), read).await.expect("the bridge neither says anything nor hangs up")
    }

    /// The next JSON message. `None` when the bridge closed instead.
    async fn recv(&mut self) -> Option<Value> {
        match self.frame().await? {
            (1, payload) => Some(serde_json::from_slice(&payload).unwrap()),
            (8, _) => None,
            (opcode, _) => panic!("unexpected frame with opcode {opcode}"),
        }
    }

    /// Everything the bridge still sends until it hangs up.
    async fn rest(&mut self) -> Vec<u8> {
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), self.r.read_to_end(&mut rest)).await.expect("the bridge did not hang up").ok();
        rest
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_without_the_token_is_refused() {
    let (proxy, control, addr) = bridged(|options| options.hello_timeout = Duration::from_millis(400)).await;
    let token = token_of(&proxy);

    // A proof made with another token: the bridge hangs up and says nothing at all.
    let mut wrong = Ext::connect(addr).await;
    assert!(wrong.hello(&"0".repeat(64), "p1").await.is_none());
    assert_eq!(wrong.rest().await, b"", "a refusal says nothing");

    // The token itself, sent in place of a proof of it.
    let mut plain = Ext::connect(addr).await;
    plain.send(&json!({"hello": 2, "nonce": "00", "mac": token, "token": token, "profile": "p1", "browser": "Chrome 149"})).await;
    assert_eq!(plain.rest().await, b"");

    // Anything else before the hello.
    let mut early = Ext::connect(addr).await;
    early.send(&json!({"event": "state", "proxy": {"on": true}})).await;
    assert_eq!(early.rest().await, b"");

    // Nothing at all: let go of after the hello's time, without a word.
    let mut silent = Ext::connect(addr).await;
    let began = std::time::Instant::now();
    assert_eq!(silent.rest().await, b"");
    assert!(began.elapsed() >= Duration::from_millis(350), "hung up after {:?}", began.elapsed());

    // None of them became the extension.
    let status = ask(&control, json!({"cmd": "bridge", "op": "status"})).await;
    assert_eq!(status["bridge"]["connected"], false, "{status}");
    let reply = ask(&control, json!({"cmd": "bridge", "op": "cookies", "url": "https://shop.test/"})).await;
    assert_eq!(reply, json!({"ok": false, "error": "no Chrome extension is connected"}));
}

/// A hello captured on its way (by a program that held the port while the proxy was down,
/// say) proves nothing to a later connection: not in the same run, not in the next run of
/// the proxy with the same token, not under another profile.
#[tokio::test(flavor = "multi_thread")]
async fn a_captured_hello_is_refused_when_replayed_into_the_next_run() {
    let tmp = tempfile::tempdir().unwrap();
    let start = async |run: usize| {
        let mut cfg = test_config(tmp.path());
        cfg.session_dir = tmp.path().join(format!("session-{run}"));
        cfg.control = Control::At(tmp.path().join(format!("c{run}.sock")));
        cfg.bridge = Some(bridge::Options::at("127.0.0.1:0".parse().unwrap()));
        Proxy::start(cfg).await.unwrap()
    };
    let token = |dir: &Path| std::fs::read_to_string(bridge::token_path(&dir.join("ca"))).unwrap().trim().to_string();

    // Run 1: the extension pairs, and its hello is captured.
    let first = start(1).await;
    let addr = first.bridge_addr().unwrap();
    let mut ext = Ext::connect(addr).await;
    let (captured, welcome) = ext.hello_kept(&token(tmp.path()), "realprofile1").await;
    assert_eq!(welcome.expect("the extension itself pairs")["ok"], true);
    let mut again = Ext::connect(addr).await;
    again.send(&captured).await;
    assert!(again.recv().await.is_none(), "the same hello again in the same run was admitted");
    drop((ext, again));
    first.stop().await;

    // Run 2, the same configuration directory and so the same token.
    let second = start(2).await;
    let addr = second.bridge_addr().unwrap();
    let control = tmp.path().join("c2.sock");
    for replayed in [captured.clone(), {
        let mut other = captured.clone();
        other["profile"] = json!("attacker01");
        other
    }] {
        let mut replay = Ext::connect(addr).await;
        replay.send(&replayed).await;
        assert!(replay.recv().await.is_none(), "a hello captured in run 1 was admitted in run 2: {replayed}");
        assert_eq!(replay.rest().await, b"", "a refusal says nothing");
    }
    let status = tokio::task::spawn_blocking(move || control::request_json(&control, &json!({"cmd": "status"})).unwrap()).await.unwrap();
    assert_eq!(status["bridge"]["connected"], false, "{status}");
    second.stop().await;
}

/// The hello's time is five seconds unless a test says otherwise.
#[test]
fn the_hello_has_five_seconds_and_a_reply_thirty() {
    let options = bridge::Options::at("127.0.0.1:7778".parse().unwrap());
    assert_eq!(options.hello_timeout, Duration::from_secs(5));
    assert_eq!(options.reply_timeout, Duration::from_secs(30));
    assert_eq!(bridge::DEFAULT_PORT, 7778);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_from_a_web_origin_is_refused_even_with_the_token() {
    let (proxy, _control, addr) = bridged(|_| {}).await;
    let token = token_of(&proxy);
    let host = addr.to_string();
    // The token in the URL or a header changes nothing: it is not looked at there.
    for origin in [
        Some("https://evil.example"),
        Some("http://127.0.0.1"),
        Some("null"),
        None,
        // Not an extension's id: 32 letters from a to p.
        Some("chrome-extension://short"),
        Some("chrome-extension://abcdefghijklmnopabcdefghijklmnoz"),
        Some("moz-extension://abcdefghijklmnopabcdefghijklmnop"),
    ] {
        let answer = upgrade(addr, &host, origin).await.err().unwrap_or_else(|| panic!("origin {origin:?} was let in"));
        assert_eq!(answer, REFUSAL, "origin {origin:?}");
    }
    // The right origin is let in, and then has to prove the token like anybody.
    let mut ext = Ext::connect(addr).await;
    assert_eq!(ext.hello(&token, "p1").await.unwrap()["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_host_header_must_name_the_bridge_itself() {
    let (_proxy, _control, addr) = bridged(|_| {}).await;
    let port = addr.port();
    for host in [format!("evil.example:{port}"), "127.0.0.1".to_string(), format!("127.0.0.1:{}", port.wrapping_add(1)), format!("127.0.0.1.evil.example:{port}"), String::new()] {
        let answer = upgrade(addr, &host, Some(ORIGIN)).await.err().unwrap_or_else(|| panic!("host {host:?} was let in"));
        assert_eq!(answer, REFUSAL, "host {host:?}");
    }
    assert!(upgrade(addr, &format!("localhost:{port}"), Some(ORIGIN)).await.is_ok());
    assert!(upgrade(addr, &format!("127.0.0.1:{port}"), Some(ORIGIN)).await.is_ok());

    // What is no upgrade at all is refused in the same words.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(format!("GET /bridge HTTP/1.1\r\nHost: {addr}\r\nOrigin: {ORIGIN}\r\n\r\n").as_bytes()).await.unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    assert_eq!(answer, REFUSAL);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_file_is_private_and_stable_across_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("config");
    let token = bridge::load_or_create_token(&dir).unwrap();
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()), "{token}");
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&bridge::token_path(&dir)), 0o600);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(bridge::load_or_create_token(&dir).unwrap(), token, "the token is made once");

    // A file that was opened up is closed again; one that holds no token is not replaced
    // behind the person's back.
    std::fs::set_permissions(bridge::token_path(&dir), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(bridge::load_or_create_token(&dir).unwrap(), token);
    assert_eq!(mode(&bridge::token_path(&dir)), 0o600);

    let other = bridge::new_token(&dir).unwrap();
    assert_ne!(other, token);
    assert_eq!(mode(&bridge::token_path(&dir)), 0o600);
    assert_eq!(bridge::load_or_create_token(&dir).unwrap(), other);

    std::fs::write(bridge::token_path(&dir), "not a token\n").unwrap();
    let refused = bridge::load_or_create_token(&dir).unwrap_err().to_string();
    assert!(refused.contains("bridge token --new"), "{refused}");
    assert!(!refused.contains("not a token"), "what the file holds is not repeated: {refused}");

    // Two runs of the proxy in one configuration directory pair with the same token.
    let mut seen = Vec::new();
    for run in 0..2 {
        let mut cfg = test_config(tmp.path());
        cfg.session_dir = tmp.path().join(format!("session-{run}"));
        cfg.bridge = Some(bridge::Options::at("127.0.0.1:0".parse().unwrap()));
        let running = Proxy::start(cfg).await.unwrap();
        seen.push(std::fs::read_to_string(bridge::token_path(&tmp.path().join("ca"))).unwrap());
        running.stop().await;
    }
    assert_eq!(seen[0], seen[1]);
}

/// Every file under `dir`, read whole.
fn files_under(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else if path.is_file() {
            // Not the control socket.
            let bytes = std::fs::read(&path).unwrap();
            found.push((path, bytes));
        }
    }
    found
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle.as_bytes())
}

#[tokio::test(flavor = "multi_thread")]
async fn cookies_are_relayed_and_answered() {
    let (proxy, control, addr) = bridged(|_| {}).await;
    let token = token_of(&proxy);
    let mut ext = Ext::paired(addr, &token, "p1").await;

    let asking = tokio::spawn({
        let control = control.clone();
        async move { ask(&control, json!({"cmd": "bridge", "op": "cookies", "url": "https://shop.test/cart"})).await }
    });
    let command = ext.recv().await.unwrap();
    assert_eq!((&command["cmd"], &command["url"]), (&json!("cookies"), &json!("https://shop.test/cart")), "{command}");
    let cookies = json!([{"name": "sid", "value": "s3cr3t-cookie-value", "domain": "shop.test", "path": "/", "secure": true, "httpOnly": true, "sameSite": "lax"}]);
    ext.send(&json!({"id": command["id"], "ok": true, "cookies": cookies, "header": "sid=s3cr3t-cookie-value", "left_out": []})).await;
    let reply = asking.await.unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["cookies"], cookies);
    assert_eq!(reply["header"], "sid=s3cr3t-cookie-value");

    // What the extension refuses is said in its words.
    let asking = tokio::spawn({
        let control = control.clone();
        async move { ask(&control, json!({"cmd": "bridge", "op": "cookies", "url": "https://bank.test/"})).await }
    });
    let command = ext.recv().await.unwrap();
    ext.send(&json!({"id": command["id"], "ok": false, "error": "no access to bank.test"})).await;
    assert_eq!(asking.await.unwrap(), json!({"ok": false, "error": "no access to bank.test"}));

    // A URL the extension has no business with never reaches it.
    let reply = ask(&control, json!({"cmd": "bridge", "op": "cookies", "url": "file:///etc/passwd"})).await;
    assert_eq!(reply["ok"], false, "{reply}");

    // The bridge wrote no cookie anywhere: not into the session, not beside the token.
    for (path, bytes) in files_under(proxy.tmp.path()) {
        assert!(!contains(&bytes, "s3cr3t-cookie-value"), "{} holds the cookie", path.display());
    }
}

/// Has the extension side take a `fetch` command, make the request it names through the
/// proxy itself with the marker (as Chrome would with the proxy switch on), and answer.
async fn fetch_through(ext: &mut Ext, send: impl AsyncFnOnce(&Value) -> u16) -> Value {
    let command = ext.recv().await.unwrap();
    assert_eq!(command["cmd"], "fetch", "{command}");
    let marker = command["marker"].as_str().expect("a request the proxy will see carries a marker").to_string();
    assert_eq!(marker.len(), 32, "{marker}");
    let status = send(&command).await;
    ext.send(&json!({"id": command["id"], "ok": true, "response": {"status": status, "headers": [["content-type", "text/plain"]], "body_b64": "b2s=", "truncated": false}, "not_set": [], "marker_sent": true})).await;
    command
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_is_relayed_and_its_exchange_is_linked() {
    let origin = origin_raw_h1();
    let (proxy, control, addr) = bridged(|_| {}).await;
    let token = token_of(&proxy);
    let mut ext = Ext::paired(addr, &token, "p1").await;

    // Something else first, so that the linked exchange is not simply the first one.
    let plain = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.url("/before"), origin.authority());
    assert_eq!(raw_exchange(proxy.addr, "GET", plain.as_bytes()).await.status, 200);

    let url = origin.url("/through-chrome");
    let asking = tokio::spawn({
        let (control, url) = (control.clone(), url.clone());
        async move { ask(&control, json!({"cmd": "bridge", "op": "fetch", "request": {"method": "GET", "url": url, "headers": [["X-Mine", "1"]]}})).await }
    });
    let (proxy_addr, authority) = (proxy.addr, origin.authority());
    let command = fetch_through(&mut ext, async |command: &Value| {
        let marker = command["marker"].as_str().unwrap();
        let request = format!("GET {} HTTP/1.1\r\nHost: {authority}\r\nX-Mine: 1\r\n{}: {marker}\r\nAccept: */*\r\n\r\n", command["request"]["url"].as_str().unwrap(), bridge::MARKER_HEADER);
        raw_exchange(proxy_addr, "GET", request.as_bytes()).await.status
    })
    .await;
    assert_eq!(command["request"]["headers"], json!([["X-Mine", "1"]]));
    let reply = asking.await.unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["recorded"], true, "{reply}");
    assert_eq!(reply["response"]["status"], 200);

    // The site saw the request without the marker, every other line as it came.
    let seen = origin.seen();
    assert_eq!(seen[1].lines(), [format!("Host: {}", origin.authority()), "X-Mine: 1".to_string(), "Accept: */*".to_string()]);

    // The exchange the reply names is that request, recorded as the client sent it but for
    // the marker, which is a note.
    let entries = proxy.entries(2).await;
    let seq = reply["seq"].as_u64().unwrap();
    assert_eq!(seq, entries[1].seq, "{reply}");
    let raw = proxy.reader().raw(seq).unwrap();
    assert_eq!(raw.url, url);
    assert!(raw.req_headers.iter().all(|h| !h.name.eq_ignore_ascii_case(bridge::MARKER_HEADER)), "{:?}", raw.req_headers);
    assert!(raw.notes.iter().any(|note| note.contains("Chrome extension")), "{:?}", raw.notes);
    for (path, bytes) in files_under(&proxy.session_dir()) {
        assert!(!contains(&bytes, command["marker"].as_str().unwrap()), "{} holds the marker", path.display());
        assert!(!contains(&bytes, &token), "{} holds the token", path.display());
    }

    // The marker was good for that one command: the same header afterwards is a client's
    // own header and passes like any other.
    let marker = command["marker"].as_str().unwrap();
    let late = format!("GET {} HTTP/1.1\r\nHost: {}\r\n{}: {marker}\r\n\r\n", origin.url("/late"), origin.authority(), bridge::MARKER_HEADER);
    assert_eq!(raw_exchange(proxy.addr, "GET", late.as_bytes()).await.status, 200);
    assert_eq!(origin.seen()[2].header(bridge::MARKER_HEADER), Some(marker.as_bytes()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_over_http2_is_linked_and_its_marker_stripped() {
    let origin = origin_tls(&["h2"]);
    let mut control = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        control = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(control.clone());
        cfg.upstream.extra_roots_pem = Some(origin.root_pem.clone());
        cfg.bridge = Some(bridge::Options::at("127.0.0.1:0".parse().unwrap()));
    })
    .await;
    let addr = proxy.running().bridge_addr().unwrap();
    let mut ext = Ext::paired(addr, &token_of(&proxy), "p1").await;

    let url = origin.url("/h2");
    let asking = tokio::spawn({
        let (control, url) = (control.clone(), url.clone());
        async move { ask(&control, json!({"cmd": "bridge", "op": "fetch", "request": {"method": "POST", "url": url, "headers": [], "body_b64": "aGk="}})).await }
    });
    let client = proxied_client(&format!("http://{}", proxy.addr), &proxy.ca_pem(), true);
    let command = fetch_through(&mut ext, async |command: &Value| {
        let marker = command["marker"].as_str().unwrap();
        let res = client.post(command["request"]["url"].as_str().unwrap()).header(bridge::MARKER_HEADER, marker).body("hi").send().await.unwrap();
        res.status().as_u16()
    })
    .await;
    assert_eq!(command["request"]["body_b64"], "aGk=");
    let reply = asking.await.unwrap();
    assert_eq!(reply["recorded"], true, "{reply}");
    let seen = origin.seen();
    assert_eq!(seen[0].version, "HTTP/2.0");
    assert_eq!(seen[0].header(bridge::MARKER_HEADER), None);
    let entries = proxy.entries(1).await;
    assert_eq!(reply["seq"].as_u64(), Some(entries[0].seq));
    let raw = proxy.reader().raw(entries[0].seq).unwrap();
    assert!(raw.req_headers.iter().all(|h| !h.name.eq_ignore_ascii_case(bridge::MARKER_HEADER)));
    assert!(raw.notes.iter().any(|note| note.contains("Chrome extension")), "{:?}", raw.notes);
}

/// A request Chrome makes for the bridge goes through the rules like any other, and the
/// rules get it without the marker: a rewrite rule changes it on its way out, a block rule
/// answers it, and neither the record, nor what left, nor the site has the marker.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_goes_through_the_rules_without_its_marker() {
    let origin = origin_raw_h1();
    let mut control = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        control = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(control.clone());
        cfg.bridge = Some(bridge::Options::at("127.0.0.1:0".parse().unwrap()));
        // The rule file where a proxy looks for it when none is named.
        let rules = json!({"version": 1,
            "block": [{"match": {"path": "/blocked-for-chrome"}, "action": "403"}],
            "rewrite": [{"match": {"path": "/through-chrome"}, "steps": [{"where": "request", "what": "header", "op": "set", "name": "X-Ruled", "value": "1"}]}]});
        std::fs::create_dir_all(&cfg.ca_dir).unwrap();
        std::fs::write(cfg.ca_dir.join("rules.json"), rules.to_string()).unwrap();
    })
    .await;
    let addr = proxy.running().bridge_addr().unwrap();
    let token = token_of(&proxy);
    let mut ext = Ext::paired(addr, &token, "p1").await;
    let (proxy_addr, authority) = (proxy.addr, origin.authority());
    let mut markers = Vec::new();

    // The rewrite rule: the site gets the header the rule set, and no marker.
    let url = origin.url("/through-chrome");
    let asking = tokio::spawn({
        let (control, url) = (control.clone(), url.clone());
        async move { ask(&control, json!({"cmd": "bridge", "op": "fetch", "request": {"method": "GET", "url": url, "headers": [["X-Mine", "1"]]}})).await }
    });
    let command = fetch_through(&mut ext, async |command: &Value| {
        let marker = command["marker"].as_str().unwrap();
        let request = format!("GET {} HTTP/1.1\r\nHost: {authority}\r\nX-Mine: 1\r\n{}: {marker}\r\nAccept: */*\r\n\r\n", command["request"]["url"].as_str().unwrap(), bridge::MARKER_HEADER);
        raw_exchange(proxy_addr, "GET", request.as_bytes()).await.status
    })
    .await;
    markers.push(command["marker"].as_str().unwrap().to_string());
    let reply = asking.await.unwrap();
    assert_eq!((reply["ok"].as_bool(), reply["recorded"].as_bool(), reply["response"]["status"].as_u64()), (Some(true), Some(true), Some(200)), "{reply}");
    let seen = origin.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].lines(), [format!("Host: {}", origin.authority()), "X-Mine: 1".to_string(), "Accept: */*".to_string(), "X-Ruled: 1".to_string()]);
    let rewritten = proxy.reader().raw(reply["seq"].as_u64().unwrap()).unwrap();
    assert_eq!((rewritten.url.as_str(), &rewritten.rules), (url.as_str(), &vec!["rewrite#0".to_string()]));
    let names = |headers: &[geist_core::http1::Header]| headers.iter().map(|h| h.name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&rewritten.req_headers), ["Host", "X-Mine", "Accept"], "the client's request, but for the marker");
    assert_eq!(names(&rewritten.sent.as_ref().expect("the rule changed the request").headers), ["Host", "X-Mine", "Accept", "X-Ruled"], "what left");
    assert!(rewritten.notes.iter().any(|note| note.contains("Chrome extension")), "{:?}", rewritten.notes);

    // The block rule: the proxy answers, the exchange is still the fetch's, the site sees nothing.
    let url = origin.url("/blocked-for-chrome");
    let asking = tokio::spawn({
        let (control, url) = (control.clone(), url.clone());
        async move { ask(&control, json!({"cmd": "bridge", "op": "fetch", "request": {"method": "GET", "url": url, "headers": []}})).await }
    });
    let command = fetch_through(&mut ext, async |command: &Value| {
        let marker = command["marker"].as_str().unwrap();
        let request = format!("GET {} HTTP/1.1\r\nHost: {authority}\r\n{}: {marker}\r\n\r\n", command["request"]["url"].as_str().unwrap(), bridge::MARKER_HEADER);
        let answer = raw_exchange(proxy_addr, "GET", request.as_bytes()).await;
        assert!(String::from_utf8_lossy(&answer.body).contains("blocked by rule block#0"), "{}", answer.head);
        answer.status
    })
    .await;
    markers.push(command["marker"].as_str().unwrap().to_string());
    let reply = asking.await.unwrap();
    assert_eq!((reply["ok"].as_bool(), reply["recorded"].as_bool(), reply["response"]["status"].as_u64()), (Some(true), Some(true), Some(403)), "{reply}");
    assert_eq!(origin.seen().len(), 1, "the site saw a blocked request");
    proxy.entries(2).await;
    let blocked = proxy.reader().raw(reply["seq"].as_u64().unwrap()).unwrap();
    assert_eq!((blocked.url.as_str(), blocked.status, &blocked.rules, &blocked.sent), (url.as_str(), 403, &vec!["block#0".to_string()], &None));
    assert_eq!(names(&blocked.req_headers), ["Host"]);
    assert!(blocked.notes.iter().any(|note| note.contains("Chrome extension")), "{:?}", blocked.notes);

    for (path, bytes) in files_under(&proxy.session_dir()) {
        for marker in &markers {
            assert!(!contains(&bytes, marker), "{} holds a marker", path.display());
        }
    }
}

/// Chrome is not going through the proxy: the extension's own account of the answer comes
/// back, and the reply says that no exchange was recorded for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_the_proxy_never_saw_is_answered_unrecorded() {
    let (proxy, control, addr) = bridged(|_| {}).await;
    let mut ext = Ext::paired(addr, &token_of(&proxy), "p1").await;
    let asking = tokio::spawn({
        let control = control.clone();
        async move { ask(&control, json!({"cmd": "bridge", "op": "fetch", "request": {"method": "GET", "url": "http://shop.test/"}})).await }
    });
    let command = ext.recv().await.unwrap();
    ext.send(&json!({"id": command["id"], "ok": true, "response": {"status": 204, "headers": [], "body_b64": "", "truncated": false}, "not_set": [{"name": "Cookie", "why": "Chrome sends its own"}], "marker_sent": false})).await;
    let reply = asking.await.unwrap();
    assert_eq!((&reply["ok"], &reply["recorded"], &reply["seq"]), (&json!(true), &json!(false), &Value::Null), "{reply}");
    assert_eq!(reply["response"]["status"], 204);
    assert_eq!(reply["not_set"][0]["name"], "Cookie");

    // What cannot be fetched is refused here, before the extension hears of it.
    for request in [json!({"method": "GET", "url": "file:///etc/passwd"}), json!({"method": "GET", "url": "javascript:alert(1)"}), json!({"method": "GE T", "url": "http://shop.test/"}), json!("http://shop.test/")] {
        let reply = ask(&control, json!({"cmd": "bridge", "op": "fetch", "request": request})).await;
        assert_eq!(reply["ok"], false, "{reply}");
    }
}

/// A host on the passthrough list is never read by the proxy: a marker sent there would
/// reach the site, so none is handed out.
#[tokio::test(flavor = "multi_thread")]
async fn no_marker_is_handed_out_for_a_host_the_proxy_does_not_read() {
    let mut control = PathBuf::new();
    let proxy = start_proxy(|cfg| {
        control = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(control.clone());
        cfg.passthrough = vec!["bank.test".to_string()];
        cfg.bridge = Some(bridge::Options::at("127.0.0.1:0".parse().unwrap()));
    })
    .await;
    let mut ext = Ext::paired(proxy.running().bridge_addr().unwrap(), &token_of(&proxy), "p1").await;
    let asking = tokio::spawn(async move { ask(&control, json!({"cmd": "bridge", "op": "fetch", "request": {"method": "GET", "url": "https://bank.test/"}})).await });
    let command = ext.recv().await.unwrap();
    assert_eq!(command["marker"], Value::Null, "{command}");
    ext.send(&json!({"id": command["id"], "ok": false, "error": "TypeError: Failed to fetch"})).await;
    assert_eq!(asking.await.unwrap()["error"], "TypeError: Failed to fetch");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_extension_is_a_clear_error() {
    let (_proxy, control, _addr) = bridged(|_| {}).await;
    for command in [
        json!({"cmd": "bridge", "op": "cookies", "url": "https://shop.test/"}),
        json!({"cmd": "bridge", "op": "fetch", "request": {"method": "GET", "url": "https://shop.test/"}}),
        json!({"cmd": "bridge", "op": "proxy", "on": true}),
    ] {
        assert_eq!(ask(&control, command).await, json!({"ok": false, "error": "no Chrome extension is connected"}));
    }
    let reply = ask(&control, json!({"cmd": "bridge", "op": "dance"})).await;
    assert_eq!(reply["ok"], false);

    // And a proxy without a bridge says that.
    let mut path = PathBuf::new();
    let _plain = start_proxy(|cfg| {
        path = cfg.ca_dir.parent().unwrap().join("c.sock");
        cfg.control = Control::At(path.clone());
    })
    .await;
    let reply = ask(&path, json!({"cmd": "bridge", "op": "status"})).await;
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(reply["error"].as_str().unwrap().contains("--bridge"), "{reply}");
    assert_eq!(ask(&path, json!({"cmd": "status"})).await["bridge"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_extension_times_out_after_30_s() {
    let (proxy, control, addr) = bridged(|options| options.reply_timeout = Duration::from_millis(300)).await;
    let mut ext = Ext::paired(addr, &token_of(&proxy), "p1").await;
    let began = std::time::Instant::now();
    let reply = ask(&control, json!({"cmd": "bridge", "op": "cookies", "url": "https://shop.test/"})).await;
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(reply["error"].as_str().unwrap().contains("did not answer"), "{reply}");
    assert!(began.elapsed() >= Duration::from_millis(250));
    // An answer that comes too late is nobody's: it is dropped, and the next command works.
    let command = ext.recv().await.unwrap();
    ext.send(&json!({"id": command["id"], "ok": true, "cookies": [{"name": "late", "value": "1"}], "header": "late=1", "left_out": []})).await;
    let asking = tokio::spawn({
        let control = control.clone();
        async move { ask(&control, json!({"cmd": "bridge", "op": "proxy", "on": false})).await }
    });
    let command = ext.recv().await.unwrap();
    assert_eq!((&command["cmd"], &command["on"]), (&json!("proxy"), &json!(false)));
    ext.send(&json!({"id": command["id"], "ok": true, "proxy": {"on": false, "hosts": []}})).await;
    assert_eq!(asking.await.unwrap(), json!({"ok": true, "proxy": {"on": false, "hosts": []}}));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_connection_replaces_the_first() {
    let (proxy, control, addr) = bridged(|_| {}).await;
    let token = token_of(&proxy);
    let mut first = Ext::paired(addr, &token, "profile-a").await;
    let mut second = Ext::paired(addr, &token, "profile-a").await;
    // The first is let go of, without a reason.
    match first.frame().await {
        None => {}
        Some((8, reason)) => assert_eq!(reason, b"", "a close says nothing"),
        Some(other) => panic!("the first connection was sent {other:?}"),
    }
    let asking = tokio::spawn({
        let control = control.clone();
        async move { ask(&control, json!({"cmd": "bridge", "op": "proxy", "on": true, "hosts": ["shop.test", "*.cdn.test"]})).await }
    });
    let command = second.recv().await.unwrap();
    assert_eq!(command["hosts"], json!(["shop.test", "*.cdn.test"]));
    second.send(&json!({"id": command["id"], "ok": true, "proxy": {"on": true, "hosts": ["shop.test", "*.cdn.test"]}})).await;
    assert_eq!(asking.await.unwrap()["proxy"]["on"], true);

    // What the extension says of itself is in the bridge's status; the proxy's own status
    // names the browser and nothing secret.
    second.send(&json!({"event": "state", "proxy": {"on": true, "hosts": ["shop.test"]}})).await;
    let mut said = Value::Null;
    for _ in 0..100 {
        said = ask(&control, json!({"cmd": "bridge", "op": "status"})).await;
        if said["bridge"]["state"]["proxy"]["on"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(said["bridge"]["state"]["proxy"]["hosts"], json!(["shop.test"]), "{said}");
    let status = ask(&control, json!({"cmd": "status"})).await;
    assert_eq!(status["bridge"], json!({"addr": addr.to_string(), "connected": true, "browser": "Chrome 149"}), "{status}");
    assert!(!status.to_string().contains(&token) && !said.to_string().contains(&token));

    // Host patterns that are none are refused before the extension hears of them.
    let reply = ask(&control, json!({"cmd": "bridge", "op": "proxy", "on": true, "hosts": ["shop.test\"; return \"PROXY evil"]})).await;
    assert_eq!(reply["ok"], false, "{reply}");

    // When the extension goes, the status says so.
    drop(second);
    for _ in 0..100 {
        if ask(&control, json!({"cmd": "status"})).await["bridge"]["connected"] == false {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the bridge still counts an extension that hung up");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bridge_binds_loopback_only() {
    for addr in ["0.0.0.0:0", "192.0.2.1:7778", "[::]:0"] {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = test_config(tmp.path());
        cfg.bridge = Some(bridge::Options::at(addr.parse().unwrap()));
        let refused = Proxy::start(cfg).await.err().unwrap_or_else(|| panic!("a bridge on {addr} was started")).to_string();
        assert!(refused.contains("loopback"), "{refused}");
        assert!(!tmp.path().join("session").exists(), "a start that fails leaves no session");
        assert!(!bridge::token_path(&tmp.path().join("ca")).exists(), "and no token");
    }
    let (_proxy, _control, addr) = bridged(|_| {}).await;
    assert!(addr.ip().is_loopback());
}

/// Nothing that arrives on the WebSocket is a command: an extension (or whatever has the
/// token) cannot make the bridge have another one fetch, and gets no answer to trying.
#[tokio::test(flavor = "multi_thread")]
async fn the_network_side_cannot_issue_commands() {
    let (proxy, control, addr) = bridged(|_| {}).await;
    let token = token_of(&proxy);
    let mut a = Ext::paired(addr, &token, "profile-a").await;
    let mut b = Ext::paired(addr, &token, "profile-b").await;
    a.send(&json!({"id": 1, "cmd": "fetch", "request": {"method": "GET", "url": "https://shop.test/"}})).await;
    a.send(&json!({"cmd": "bridge", "op": "cookies", "url": "https://shop.test/"})).await;
    a.send(&json!({"id": 99, "ok": true, "cookies": []})).await;
    // The newest connection is the one commands go to, and it hears only the control socket's.
    let asking = tokio::spawn({
        let control = control.clone();
        async move { ask(&control, json!({"cmd": "bridge", "op": "cookies", "url": "https://shop.test/"})).await }
    });
    let command = b.recv().await.unwrap();
    assert_eq!(command["cmd"], "cookies", "{command}");
    assert_eq!(command["url"], "https://shop.test/");
    b.send(&json!({"id": command["id"], "ok": true, "cookies": [], "header": "", "left_out": []})).await;
    assert_eq!(asking.await.unwrap()["ok"], true);
    // And `a` was told nothing in all that time.
    a.w.write_all(&frame(9, b"still there?", true)).await.unwrap();
    assert_eq!(a.frame().await, Some((10, b"still there?".to_vec())), "a ping is answered with its pong, and nothing came before it");
}

#[tokio::test(flavor = "multi_thread")]
async fn frames_that_break_the_rules_end_the_connection() {
    let (proxy, _control, addr) = bridged(|options| options.max_message = 64 * 1024).await;
    let token = token_of(&proxy);

    // A client must mask.
    let mut unmasked = Ext::paired(addr, &token, "p1").await;
    unmasked.w.write_all(&frame(1, br#"{"event":"ping"}"#, false)).await.unwrap();
    assert!(unmasked.recv().await.is_none());

    // A frame larger than the cap is not read: the length it claims is enough.
    let mut large = Ext::paired(addr, &token, "p2").await;
    let mut head = vec![0x81, 0x80 | 127];
    head.extend_from_slice(&(64u64 * 1024 + 1).to_be_bytes());
    head.extend_from_slice(&[1, 2, 3, 4]);
    large.w.write_all(&head).await.unwrap();
    assert!(large.recv().await.is_none());

    // Nor is a message that grows past it fragment by fragment.
    let mut many = Ext::paired(addr, &token, "p3").await;
    let piece = vec![b' '; 40 * 1024];
    let mut first = frame(1, &piece, true);
    first[0] = 0x01;
    many.w.write_all(&first).await.unwrap();
    let mut second = frame(0, &piece, true);
    second[0] = 0x00;
    let _ = many.w.write_all(&second).await;
    assert!(many.recv().await.is_none());

    // A message in two fragments within the cap is one message; binary is not spoken.
    let mut split = Ext::paired(addr, &token, "p4").await;
    let mut first = frame(1, br#"{"event":"#, true);
    first[0] = 0x01;
    split.w.write_all(&first).await.unwrap();
    split.w.write_all(&frame(0, br#""ping"}"#, true)).await.unwrap();
    split.w.write_all(&frame(9, b"", true)).await.unwrap();
    assert_eq!(split.frame().await, Some((10, Vec::new())));
    split.w.write_all(&frame(2, b"\x00\x01", true)).await.unwrap();
    assert!(split.recv().await.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_token_disconnects_the_extension() {
    let (proxy, control, addr) = bridged(|_| {}).await;
    let old = token_of(&proxy);
    let mut ext = Ext::paired(addr, &old, "p1").await;
    let reply = ask(&control, json!({"cmd": "bridge", "op": "new-token"})).await;
    assert_eq!(reply, json!({"ok": true}), "the token is never in a reply");
    assert!(ext.recv().await.is_none(), "the extension that had the old token is let go of");
    let new = token_of(&proxy);
    assert_ne!(new, old);
    let mut stale = Ext::connect(addr).await;
    assert!(stale.hello(&old, "p1").await.is_none());
    let mut ext = Ext::paired(addr, &new, "p1").await;

    // Replaced in its file behind the running proxy's back (`bridge token --new` with no
    // control socket to ask): the file is the token all the same, at once.
    let newer = bridge::new_token(&proxy.tmp.path().join("ca")).unwrap();
    assert_eq!(ask(&control, json!({"cmd": "bridge", "op": "cookies", "url": "https://shop.test/"})).await["error"], "no Chrome extension is connected");
    assert!(ext.recv().await.is_none());
    let mut stale = Ext::connect(addr).await;
    assert!(stale.hello(&new, "p1").await.is_none());
    Ext::paired(addr, &newer, "p1").await;
}
