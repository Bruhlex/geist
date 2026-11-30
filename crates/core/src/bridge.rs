//! The bridge: a WebSocket on a loopback port of its own (`run --bridge [PORT]`), on which
//! the Chrome extension in `extension/` waits for what the proxy asks of the browser: the
//! cookies Chrome holds for a URL, a request made by Chrome itself, the browser's proxy
//! setting switched to this proxy and back.
//!
//! **Who may ask what.** Commands go one way only: from the control socket (a Unix socket
//! of mode 0600, see [`crate::control`]) through the bridge to the extension. Nothing that
//! arrives on the WebSocket is ever a command: the extension answers what it was asked
//! (`{"id",…}`) and says how it stands (`{"event":"state",…}`), and anything else is
//! dropped. So whoever reaches the port cannot make a browser fetch.
//!
//! **Who is let in.** What the extension hands over is the browser's session: every guard
//! must hold, and a refusal says nothing about which one did not.
//!
//! - The port is on a loopback address or the proxy does not start ([`check_loopback`]).
//! - The upgrade request must name the bridge itself in `Host` (`127.0.0.1:<port>` as it is
//!   bound, or `localhost:<port>`): a page that had its own name resolve to this machine
//!   sends its own name. Its `Origin` must be `chrome-extension://` and an extension's id.
//!   A browser lets no web page claim that origin. Anything else is a bare `403`.
//! - A program that is no browser can claim any origin, so the upgrade is not enough: the
//!   first message, within [`HELLO_TIMEOUT`], must prove the pairing token
//!   (`<config dir>/bridge-token`, [`load_or_create_token`]). Until it has, nothing else is
//!   read and nothing but the challenge is said; a wrong proof, anything else, or silence
//!   ends the connection without a word. The token is never in a URL, a log, `status` or
//!   the session.
//! - The token itself does not travel, and a proof is good for one connection. Right after
//!   the upgrade the bridge sends `{"challenge":"<64 hex>"}`, 32 fresh random bytes. The
//!   extension's hello carries a nonce of its own and
//!   `HMAC-SHA256(token, "geist-bridge-v2|client|<challenge>|<nonce>|<profile>")`
//!   ([`proof`]), compared in constant time ([`ct_eq`]); the bridge answers with
//!   `HMAC-SHA256(token, "geist-bridge-v2|server|<challenge>|<nonce>")`, and the extension
//!   obeys only a bridge that has given it. A program that listens on the port while the
//!   proxy is not running learns nothing it could pair with: a hello it captured covers its
//!   own challenge, which no later connection is sent, and the profile it names. Nor can
//!   it command the extension.
//!
//! **Messages** are JSON, one per text message. To the extension, first `{"challenge"}`, the
//! welcome `{"ok":true,"mac","proxy","version"}`, then:
//! `{"id",cmd:"cookies","url"}`, `{"id","cmd":"fetch","request":{"method","url","headers":[["n","v"]],"body_b64"},"marker":"…"|null}`,
//! `{"id","cmd":"proxy","on":bool,"hosts":[…]}`. From it: `{"id","ok":true,…}` or
//! `{"id","ok":false,"error":"…"}`, `{"event":"state",…}` and `{"event":"ping"}` (which
//! keeps its service worker awake). A message is at most [`MAX_MESSAGE`] bytes, fragments
//! together; the extension's frames must be masked, as a client's are.
//!
//! **Cookies** the extension returns pass through to the control request that asked and
//! are held nowhere else: the bridge writes nothing but its token file.
//!
//! **A fetch and its record.** When Chrome is sent through this proxy, a request the
//! extension makes arrives here like any other. To say which exchange it became, the
//! `fetch` command carries a one-time marker the extension sends as the header
//! [`MARKER_HEADER`]; the listeners take that header off before the request is recorded as
//! the client's and before it is forwarded ([`claim`]), note that they did, and tell the
//! bridge the exchange's number. A marker is good while its command is being answered and
//! for no other value; a header of that name with any other value is a client's own and
//! passes untouched. None is handed out for a host the proxy would not read (passthrough):
//! there it would reach the site.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};

use crate::http1::{self, Header, RequestHead};
use crate::listener::Shared;
use crate::replay::ComposeRequest;
use crate::session::ExchangeWriter;

/// The port `run --bridge` uses when none is given.
pub const DEFAULT_PORT: u16 = 7778;
/// The token's file in the configuration directory.
pub const TOKEN_FILE: &str = "bridge-token";
/// How long a connection has, from the moment it is accepted, to ask for the upgrade and
/// prove the token.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the extension has to answer a command.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest message read from the extension: a response body of [`BODY_CAP`] bytes in
/// base64, its head, and room to spare.
pub const MAX_MESSAGE: usize = 8 << 20;
/// The largest body a fetch through Chrome sends or reports back.
pub const BODY_CAP: usize = 4 << 20;
/// How long a paired extension may say nothing at all. Its keepalive comes every 20 s.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// The header that marks a request as the answer to one `fetch` command. Never forwarded.
pub const MARKER_HEADER: &str = "x-geist-bridge-fetch";
/// The one path the WebSocket is at.
pub const PATH: &str = "/bridge";
/// Connections served at once, the ones that have not proved anything among them.
const MAX_CONNECTIONS: usize = 8;
const NO_EXTENSION: &str = "no Chrome extension is connected";
/// Every refusal before the upgrade, whatever was wrong.
const REFUSAL: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Where the bridge listens and how patient it is. The defaults are the constants above;
/// tests shorten them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// A loopback address; any other is refused at start.
    pub addr: SocketAddr,
    pub hello_timeout: Duration,
    pub reply_timeout: Duration,
    pub max_message: usize,
}

impl Options {
    pub fn at(addr: SocketAddr) -> Options {
        Options { addr, hello_timeout: HELLO_TIMEOUT, reply_timeout: REPLY_TIMEOUT, max_message: MAX_MESSAGE }
    }
}

/// Refuses an address that is not a loopback one: what the bridge relays is a browser's
/// session.
pub fn check_loopback(addr: SocketAddr) -> io::Result<()> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("the bridge to the Chrome extension relays a browser's cookies and listens on a loopback address only (127.0.0.1 or ::1), not on {addr}"),
    ))
}

// ---------------------------------------------------------------------------------------
// The token.

/// Where the pairing token is kept.
pub fn token_path(config_dir: &Path) -> PathBuf {
    config_dir.join(TOKEN_FILE)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_token(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 32 bytes from the system's random source, as 64 hex digits.
fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(hex(&buf))
}

fn make_dir(dir: &Path) -> io::Result<()> {
    if !dir.is_dir() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    Ok(())
}

/// The pairing token of this configuration directory, made when there is none yet: 32
/// random bytes from the system as hex, in a file of mode 0600. A directory that is
/// missing is created with mode 0700; a token file others could read is closed to them
/// again. A file that holds no token is an error and stays: `bridge token --new` replaces
/// it. Nothing of the file's contents is ever part of an error.
pub fn load_or_create_token(config_dir: &Path) -> io::Result<String> {
    let path = token_path(config_dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let token = text.trim();
            if !is_token(token) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} does not hold a pairing token: make a new one with `geist bridge token --new`", path.display()),
                ));
            }
            if std::fs::metadata(&path)?.permissions().mode() & 0o077 != 0 {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            }
            Ok(token.to_string())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => new_token(config_dir),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

/// Replaces the pairing token (or makes the first). The file is written beside its place
/// with mode 0600 and moved there: nobody ever reads half a token or one that is open.
pub fn new_token(config_dir: &Path) -> io::Result<String> {
    make_dir(config_dir)?;
    let token = random_hex(32)?;
    let path = token_path(config_dir);
    let beside = config_dir.join(format!(".{TOKEN_FILE}.{}", std::process::id()));
    let _ = std::fs::remove_file(&beside);
    let written = (|| {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&beside)?;
        file.write_all(format!("{token}\n").as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&beside, &path)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&beside);
        return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display())));
    }
    Ok(token)
}

// ---------------------------------------------------------------------------------------
// Proofs.

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner = Sha256::new().chain_update(block.map(|b| b ^ 0x36)).chain_update(message).finalize();
    Sha256::new().chain_update(block.map(|b| b ^ 0x5c)).chain_update(inner).finalize().into()
}

/// What proves the token without sending it: `HMAC-SHA256`, keyed with the token's text, over
/// `geist-bridge-v2|<role>|` and `fields` joined with `|`, as hex. The extension's
/// (`client`) fields are the connection's challenge, its nonce and its profile id; the
/// bridge's (`server`) the challenge and that nonce. None of them can hold a `|`.
pub fn proof(token: &str, role: &str, fields: &[&str]) -> String {
    let mut message = format!("geist-bridge-v2|{role}");
    for field in fields {
        message.push('|');
        message.push_str(field);
    }
    hex(&hmac_sha256(token.as_bytes(), message.as_bytes()))
}

/// Whether two byte strings are equal, in a time that depends on their length alone.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut differ = 0u8;
    for (x, y) in a.iter().zip(b) {
        differ |= x ^ y;
    }
    std::hint::black_box(differ) == 0
}

/// SHA-1, for the one thing WebSocket needs it for: the handshake's accept key. It guards
/// nothing.
fn sha1(message: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((message.len() as u64) * 8).to_be_bytes());
    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..20 => ((b & c) | (!b & d), 0x5A82_7999),
                20..40 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let next = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
        }
        for (sum, add) in h.iter_mut().zip([a, b, c, d, e]) {
            *sum = sum.wrapping_add(add);
        }
    }
    let mut out = [0u8; 20];
    for (place, word) in out.chunks_exact_mut(4).zip(h) {
        place.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key` (RFC 6455, 4.2.2).
fn accept_key(key: &str) -> String {
    BASE64.encode(sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()))
}

// ---------------------------------------------------------------------------------------
// WebSocket, as much of it as the bridge speaks.

enum Message {
    Text(String),
    Ping(Vec<u8>),
    Pong,
    Close,
}

/// Reads a client's messages: masked frames, no extension, text only, fragments joined,
/// never more than `cap` bytes of one message held.
struct WsReader<R> {
    r: R,
    cap: usize,
    /// The fragments of a message whose last one has not come.
    partial: Option<Vec<u8>>,
}

fn broken(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

impl<R: AsyncRead + Unpin> WsReader<R> {
    async fn next(&mut self) -> io::Result<Message> {
        loop {
            let mut head = [0u8; 2];
            self.r.read_exact(&mut head).await?;
            let (fin, opcode) = (head[0] & 0x80 != 0, head[0] & 0x0f);
            if head[0] & 0x70 != 0 {
                return Err(broken("a frame of an extension that was not agreed on"));
            }
            if head[1] & 0x80 == 0 {
                return Err(broken("a client's frame that is not masked"));
            }
            let length = match head[1] & 0x7f {
                126 => {
                    let mut len = [0u8; 2];
                    self.r.read_exact(&mut len).await?;
                    u64::from(u16::from_be_bytes(len))
                }
                127 => {
                    let mut len = [0u8; 8];
                    self.r.read_exact(&mut len).await?;
                    u64::from_be_bytes(len)
                }
                n => u64::from(n),
            };
            let control = opcode & 0x08 != 0;
            if control && (!fin || length > 125) {
                return Err(broken("a control frame that is fragmented or too long"));
            }
            // Before a byte of the payload is read: the length a frame claims is enough.
            let held = self.partial.as_ref().map_or(0, Vec::len) as u64;
            if !control && held + length > self.cap as u64 {
                return Err(broken("a message larger than the bridge reads"));
            }
            let mut key = [0u8; 4];
            self.r.read_exact(&mut key).await?;
            let mut payload = vec![0u8; length as usize];
            self.r.read_exact(&mut payload).await?;
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= key[i % 4];
            }
            match opcode {
                0x8 => return Ok(Message::Close),
                0x9 => return Ok(Message::Ping(payload)),
                0xA => return Ok(Message::Pong),
                0x1 if self.partial.is_none() => self.partial = Some(payload),
                0x0 if self.partial.is_some() => self.partial.as_mut().expect("checked").extend_from_slice(&payload),
                _ => return Err(broken("a frame that is neither text nor expected here")),
            }
            if fin {
                let whole = self.partial.take().unwrap_or_default();
                return String::from_utf8(whole).map(Message::Text).map_err(|_| broken("text that is not UTF-8"));
            }
        }
    }
}

/// One frame from the server: whole, unmasked.
fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    match payload.len() {
        n if n < 126 => out.push(n as u8),
        n if n < 65536 => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

// ---------------------------------------------------------------------------------------
// The bridge of a running proxy.

/// One paired extension.
struct Conn {
    serial: u64,
    /// The id the extension gave its browser profile: one connection for each.
    profile: String,
    /// `Chrome 149`, as the extension says.
    browser: String,
    out: mpsc::Sender<String>,
    /// The commands it has not answered yet, by their id.
    waiting: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    /// What it last said of itself (`{"event":"state",…}`).
    state: Mutex<Value>,
    /// Told when the connection is to end: it was replaced, or the token was.
    end: Notify,
}

pub(crate) struct Bridge {
    addr: SocketAddr,
    options: Options,
    config_dir: PathBuf,
    /// The proxy's HTTP port, which the extension points Chrome at.
    proxy: SocketAddr,
    token: Mutex<String>,
    /// The paired extensions, the one that connected last at the end: commands go to it.
    conns: Mutex<Vec<Arc<Conn>>>,
    /// The markers of the `fetch` commands being answered, and the exchanges each was seen on.
    markers: Mutex<HashMap<String, Vec<u64>>>,
    next: AtomicU64,
    places: Arc<Semaphore>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Binds the bridge's port. The address must be a loopback one.
pub(crate) async fn bind(options: &Options) -> io::Result<TcpListener> {
    check_loopback(options.addr)?;
    TcpListener::bind(options.addr)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("cannot listen on {} for the bridge to the Chrome extension: {e}", options.addr)))
}

impl Bridge {
    pub(crate) fn new(listener: &TcpListener, options: Options, config_dir: &Path, proxy: SocketAddr, token: String) -> io::Result<Bridge> {
        Ok(Bridge {
            addr: listener.local_addr()?,
            options,
            config_dir: config_dir.to_path_buf(),
            proxy,
            token: Mutex::new(token),
            conns: Mutex::default(),
            markers: Mutex::default(),
            next: AtomicU64::new(1),
            places: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn newest(&self) -> Option<Arc<Conn>> {
        locked(&self.conns).last().cloned()
    }

    /// What the proxy's `status` says of the bridge: never anything secret.
    fn summary(&self) -> Value {
        let newest = self.newest();
        json!({"addr": self.addr.to_string(), "connected": newest.is_some(), "browser": newest.map(|conn| conn.browser.clone())})
    }

    /// The token as its file has it now. One that was replaced there while the proxy runs
    /// (`bridge token --new` without the proxy's control socket) is the token from then
    /// on, and whoever paired with the old one is let go of. A file that is gone or holds
    /// none changes nothing.
    fn current_token(&self) -> String {
        let on_disk = std::fs::read_to_string(token_path(&self.config_dir)).ok().map(|text| text.trim().to_string()).filter(|text| is_token(text));
        let mut token = locked(&self.token);
        if let Some(on_disk) = on_disk.filter(|on_disk| !ct_eq(on_disk.as_bytes(), token.as_bytes())) {
            *token = on_disk;
            for conn in locked(&self.conns).drain(..) {
                conn.end.notify_one();
            }
        }
        token.clone()
    }

    /// Whether a hello proves the token for this connection: its MAC covers the challenge
    /// this connection was sent, the hello's nonce and its profile. A challenge is sent once,
    /// so a hello is good once.
    fn proven(&self, challenge: &str, nonce: &str, profile: &str, mac: &str) -> bool {
        let expected = proof(&self.current_token(), "client", &[challenge, nonce, profile]);
        ct_eq(mac.as_bytes(), expected.as_bytes())
    }

    /// Takes a paired extension in. One of the same profile that was there is let go of.
    fn admit(&self, conn: Arc<Conn>) {
        let mut conns = locked(&self.conns);
        conns.retain(|old| {
            let replaced = old.profile == conn.profile;
            if replaced {
                old.end.notify_one();
            }
            !replaced
        });
        conns.push(conn);
    }

    fn forget(&self, serial: u64) {
        locked(&self.conns).retain(|conn| conn.serial != serial);
    }

    /// A new token: every extension paired with the old one is let go of.
    fn rotate(&self) -> io::Result<()> {
        let token = new_token(&self.config_dir)?;
        *locked(&self.token) = token;
        for conn in locked(&self.conns).drain(..) {
            conn.end.notify_one();
        }
        Ok(())
    }

    /// Sends a command to the extension that connected last and waits for its answer.
    async fn command(&self, mut message: Value) -> Result<Value, String> {
        self.current_token();
        let conn = self.newest().ok_or(NO_EXTENSION)?;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        message["id"] = json!(id);
        let (answer, answered) = oneshot::channel();
        locked(&conn.waiting).insert(id, answer);
        if conn.out.send(message.to_string()).await.is_err() {
            locked(&conn.waiting).remove(&id);
            return Err(NO_EXTENSION.to_string());
        }
        match tokio::time::timeout(self.options.reply_timeout, answered).await {
            Ok(Ok(reply)) if reply["ok"] == true => Ok(reply),
            Ok(Ok(reply)) => Err(reply["error"].as_str().unwrap_or("the Chrome extension refused and gave no reason").to_string()),
            Ok(Err(_)) => Err("the Chrome extension disconnected before it answered".to_string()),
            Err(_) => {
                locked(&conn.waiting).remove(&id);
                Err(format!("the Chrome extension did not answer within {} s", self.options.reply_timeout.as_secs_f32()))
            }
        }
    }

    /// Takes the marker of a `fetch` command that is being answered off a request head:
    /// out of `headers`, and out of the head's bytes when there are any. `None`, and
    /// nothing touched, for every other request.
    fn take_marker(&self, headers: &mut Vec<Header>, raw: Option<&mut Vec<u8>>) -> Option<String> {
        let markers = locked(&self.markers);
        if markers.is_empty() {
            return None;
        }
        let at = headers.iter().position(|h| {
            h.name.eq_ignore_ascii_case(MARKER_HEADER) && std::str::from_utf8(&h.value).is_ok_and(|value| markers.contains_key(value.trim()))
        })?;
        let marker = String::from_utf8_lossy(&headers.remove(at).value).trim().to_string();
        if let Some(raw) = raw {
            strip_line(raw, MARKER_HEADER, &marker);
        }
        Some(marker)
    }
}

/// Removes the line `name: value` from the bytes of a request head.
fn strip_line(raw: &mut Vec<u8>, name: &str, value: &str) {
    let mut start = 0;
    while start < raw.len() {
        let end = raw[start..].iter().position(|b| *b == b'\n').map_or(raw.len(), |at| start + at + 1);
        let line = &raw[start..end];
        if let Some(colon) = line.iter().position(|b| *b == b':')
            && line[..colon].eq_ignore_ascii_case(name.as_bytes())
            && line[colon + 1..].trim_ascii() == value.as_bytes()
        {
            raw.drain(start..end);
            return;
        }
        start = end;
    }
}

/// For the listeners, at every request head: when the bridge is on and the head carries
/// the marker of a `fetch` command that is being answered, the marker is taken off (before
/// the request is recorded and forwarded) and returned for [`link`].
pub(crate) fn claim(shared: &Shared, headers: &mut Vec<Header>, raw: Option<&mut Vec<u8>>) -> Option<String> {
    shared.bridge.as_ref()?.take_marker(headers, raw)
}

/// Says on the record of the exchange a claimed request became where it came from, and
/// tells the bridge its number.
pub(crate) fn link(shared: &Shared, marker: Option<String>, record: &mut ExchangeWriter) {
    let (Some(marker), Some(bridge)) = (marker, shared.bridge.as_ref()) else { return };
    record.note(&format!(
        "made by Chrome for the proxy, through the Chrome extension (Compose, identity \"Chrome\"): its marker header `{MARKER_HEADER}` \
         was taken off before the request was recorded and forwarded"
    ));
    if let Some(seen) = locked(&bridge.markers).get_mut(&marker) {
        seen.push(record.seq());
    }
}

/// Accepts the bridge's connections until the proxy stops.
pub(crate) fn spawn(listener: TcpListener, shared: Arc<Shared>) {
    let Some(bridge) = shared.bridge.clone() else { return };
    let accept = shared.clone();
    shared.tasks.spawn(async move {
        loop {
            // A place first: beyond the cap a client waits in the listen queue.
            let Ok(place) = bridge.places.clone().acquire_owned().await else { return };
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            // The listener is on loopback, so the peer is; were it ever not, it gets nothing.
            if !peer.ip().is_loopback() {
                continue;
            }
            let (bridge, shared) = (bridge.clone(), accept.clone());
            accept.tasks.spawn(async move {
                let _place = place;
                connection(tcp, bridge, shared).await;
            });
        }
    });
}

fn one<'a>(head: &'a RequestHead, name: &str) -> Option<&'a str> {
    let mut found = head.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    match (found.next(), found.next()) {
        (Some(only), None) => std::str::from_utf8(&only.value).ok(),
        _ => None,
    }
}

/// `chrome-extension://` and an extension's id: 32 letters from `a` to `p`.
fn is_extension_origin(origin: &str) -> bool {
    origin.strip_prefix("chrome-extension://").is_some_and(|id| id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b)))
}

/// The key to answer the upgrade with, when the request is one the bridge accepts: a
/// WebSocket upgrade of `GET /bridge`, to the bridge by its own name, from an extension.
fn upgrade_key(head: &RequestHead, addr: SocketAddr) -> Option<&str> {
    let own = [addr.to_string(), format!("localhost:{}", addr.port())];
    let host = one(head, "host")?;
    let key = one(head, "sec-websocket-key")?;
    let ok = head.method == "GET"
        && head.target == PATH
        && head.version == 1
        && own.iter().any(|name| name.eq_ignore_ascii_case(host))
        && is_extension_origin(one(head, "origin")?)
        && one(head, "upgrade")?.eq_ignore_ascii_case("websocket")
        && crate::listener::has_token(&head.headers, "connection", "upgrade")
        && one(head, "sec-websocket-version")? == "13"
        && BASE64.decode(key).is_ok_and(|key| key.len() == 16);
    ok.then_some(key)
}

/// A name the extension gives: short, and of characters that can stand anywhere.
fn label(value: &Value, max: usize, also: &[u8]) -> Option<String> {
    let text = value.as_str()?;
    (!text.is_empty() && text.len() <= max && text.bytes().all(|b| b.is_ascii_alphanumeric() || also.contains(&b))).then(|| text.to_string())
}

/// The hello, the answer to `challenge`:
/// `{"hello":2,"nonce":"<32 hex>","mac":"…","profile":"…","browser":"…"}`.
fn hello(bridge: &Bridge, challenge: &str, text: &str) -> Option<(String, String, String)> {
    let said: Value = serde_json::from_str(text).ok()?;
    let nonce = said["nonce"].as_str().filter(|nonce| nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let mac = said["mac"].as_str()?;
    let profile = label(&said["profile"], 64, b"-_")?;
    if said["hello"] != 2 || !bridge.proven(challenge, nonce, &profile, mac) {
        return None;
    }
    let browser = label(&said["browser"], 64, b" .-_/").unwrap_or_else(|| "Chrome".to_string());
    Some((nonce.to_string(), profile, browser))
}

async fn connection(tcp: TcpStream, bridge: Arc<Bridge>, shared: Arc<Shared>) {
    let _ = tcp.set_nodelay(true);
    let (read, mut write) = tcp.into_split();
    let mut reader = BufReader::new(read);
    // One clock for the upgrade and the hello: whoever has not proved the token by then
    // is let go of.
    let deadline = tokio::time::Instant::now() + bridge.options.hello_timeout;
    let Ok(head) = tokio::time::timeout_at(deadline, http1::read_request_head(&mut reader)).await else { return };
    let key = head.as_ref().ok().and_then(|head| upgrade_key(head, bridge.addr));
    let Some(key) = key else {
        // Whatever was wrong, in the same words; and nobody is told what the port is for.
        if !matches!(head, Err(http1::HeadError::Closed)) {
            let _ = write.write_all(REFUSAL).await;
            let _ = write.shutdown().await;
        }
        return;
    };
    // This connection's challenge, which the hello must cover: one no other connection is sent.
    let Ok(challenge) = random_hex(32) else { return };
    let mut accepted = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", accept_key(key)).into_bytes();
    accepted.extend_from_slice(&server_frame(1, json!({"challenge": challenge}).to_string().as_bytes()));
    if write.write_all(&accepted).await.is_err() {
        return;
    }
    let mut messages = WsReader { r: reader, cap: bridge.options.max_message, partial: None };
    // The first message is the hello or the connection ends, without a word: not a close
    // frame, not a reason.
    let Ok(Ok(Message::Text(first))) = tokio::time::timeout_at(deadline, messages.next()).await else { return };
    let Some((nonce, profile, browser)) = hello(&bridge, &challenge, &first) else { return };
    let welcome = json!({
        "ok": true,
        "mac": proof(&locked(&bridge.token), "server", &[&challenge, &nonce]),
        "proxy": bridge.proxy.to_string(),
        "version": env!("CARGO_PKG_VERSION"),
    });
    if write.write_all(&server_frame(1, welcome.to_string().as_bytes())).await.is_err() {
        return;
    }

    let (out, mut outgoing) = mpsc::channel::<String>(8);
    let conn = Arc::new(Conn {
        serial: bridge.next.fetch_add(1, Ordering::Relaxed),
        profile,
        browser,
        out,
        waiting: Mutex::default(),
        state: Mutex::new(Value::Null),
        end: Notify::new(),
    });
    bridge.admit(conn.clone());

    // Reading has a task of its own: a frame half read must not be lost to a command that
    // is to be written meanwhile.
    let (heard, mut incoming) = mpsc::channel::<Message>(8);
    shared.tasks.spawn(async move {
        loop {
            let next = tokio::select! {
                next = tokio::time::timeout(IDLE_TIMEOUT, messages.next()) => next,
                _ = heard.closed() => return,
            };
            let Ok(Ok(message)) = next else { return };
            if heard.send(message).await.is_err() {
                return;
            }
        }
    });
    loop {
        tokio::select! {
            message = incoming.recv() => match message {
                Some(Message::Text(text)) => said(&conn, &text),
                Some(Message::Ping(payload)) => {
                    if write.write_all(&server_frame(0xA, &payload)).await.is_err() {
                        break;
                    }
                }
                Some(Message::Pong) => {}
                // Its close is answered with one, as empty; a broken frame with nothing.
                Some(Message::Close) => {
                    let _ = write.write_all(&server_frame(8, b"")).await;
                    break;
                }
                None => break,
            },
            command = outgoing.recv() => match command {
                Some(text) => {
                    if write.write_all(&server_frame(1, text.as_bytes())).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            _ = conn.end.notified() => {
                let _ = write.write_all(&server_frame(8, b"")).await;
                break;
            }
        }
    }
    let _ = write.shutdown().await;
    bridge.forget(conn.serial);
    // Whoever waits for an answer of this connection learns at once that none will come.
    locked(&conn.waiting).clear();
}

/// What a paired extension said: an answer to a command it was sent, or how it stands.
/// Anything else is nothing: no message from this side is ever a command.
fn said(conn: &Conn, text: &str) {
    let Ok(mut message) = serde_json::from_str::<Value>(text) else { return };
    if message["event"] == "state" {
        if let Some(fields) = message.as_object_mut() {
            fields.remove("event");
        }
        *locked(&conn.state) = message;
        return;
    }
    let Some(id) = message["id"].as_u64() else { return };
    if !message["ok"].is_boolean() {
        return;
    }
    if let Some(waiting) = locked(&conn.waiting).remove(&id) {
        let _ = waiting.send(message);
    }
}

// ---------------------------------------------------------------------------------------
// The control socket's `bridge` command.

/// `"bridge"` of the proxy's `status`: `null` without a bridge, else
/// `{"addr":"127.0.0.1:7778","connected":bool,"browser":"Chrome 149"|null}`.
pub(crate) fn status(shared: &Shared) -> Value {
    shared.bridge.as_ref().map_or(Value::Null, |bridge| bridge.summary())
}

fn failed(error: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": error.to_string()})
}

/// An extension's answer as the control socket's: without the id it was matched by.
fn passed_on(mut reply: Value) -> Value {
    if let Some(fields) = reply.as_object_mut() {
        fields.remove("id");
    }
    reply
}

/// A host the browser's proxy switch can be limited to: a name, or `*.` and a name.
pub fn is_host_pattern(text: &str) -> bool {
    let name = text.strip_prefix("*.").unwrap_or(text);
    !name.is_empty()
        && text.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty() && !label.starts_with('-') && !label.ends_with('-') && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// An absolute `http://` or `https://` URL with a host and nothing a URL cannot hold.
fn is_web_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else { return false };
    let https = scheme.eq_ignore_ascii_case("https");
    (https || scheme.eq_ignore_ascii_case("http"))
        && !url.bytes().any(|b| b <= b' ' || b == 0x7f)
        && !rest.starts_with(['/', '?', '#'])
        && crate::tls::url_target(url, if https { "https" } else { "http" }).is_some_and(|(host, _)| !host.is_empty())
}

/// The request of a `fetch` command, as the extension is sent it; or why Chrome cannot be
/// asked to make it.
fn fetch_request(asked: &Value) -> Result<Value, String> {
    let request = ComposeRequest::from_json(&asked["request"])?;
    if request.method.is_empty() || request.method.len() > 32 || !request.method.bytes().all(is_token_char) {
        return Err(format!("{:?} is not a request method", request.method));
    }
    if ["CONNECT", "TRACE", "TRACK"].iter().any(|refused| request.method.eq_ignore_ascii_case(refused)) {
        return Err(format!("Chrome makes no {} request for an extension", request.method.to_ascii_uppercase()));
    }
    if !is_web_url(&request.url) {
        return Err(format!("URL {:?} cannot be requested through Chrome: an absolute http:// or https:// URL with a host is needed", request.url));
    }
    let bodiless = request.method.eq_ignore_ascii_case("GET") || request.method.eq_ignore_ascii_case("HEAD");
    if bodiless && !request.body.is_empty() {
        return Err(format!("Chrome sends no body with a {} request", request.method.to_ascii_uppercase()));
    }
    if request.body.len() > BODY_CAP {
        return Err(format!("the body has {} bytes; through Chrome at most {BODY_CAP} are sent", request.body.len()));
    }
    let mut headers = Vec::new();
    for header in &request.headers {
        let value = std::str::from_utf8(&header.value).ok().filter(|value| !value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)));
        let (true, Some(value)) = (!header.name.is_empty() && header.name.bytes().all(is_token_char), value) else {
            return Err(format!("the header {:?} cannot be sent through Chrome: its name or its value is not what a header can hold", header.name));
        };
        if header.name.eq_ignore_ascii_case(MARKER_HEADER) {
            return Err(format!("the header {MARKER_HEADER} is the proxy's own and cannot be sent"));
        }
        headers.push(json!([header.name, value]));
    }
    Ok(json!({
        "method": request.method,
        "url": request.url,
        "headers": headers,
        "body_b64": (!request.body.is_empty()).then(|| BASE64.encode(&request.body)),
    }))
}

/// Whether a request for `url` that comes through this proxy is read by it (and its marker
/// thereby taken off): always over plain HTTP, over TLS when the host is intercepted.
fn reads(shared: &Shared, url: &str) -> bool {
    if url.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("http:")) {
        return true;
    }
    crate::tls::url_target(url, "https").is_some_and(|(host, _)| crate::tls::intercepts(&host, &shared.passthrough, &shared.focus))
}

async fn fetch(shared: &Shared, bridge: &Bridge, asked: &Value) -> Result<Value, String> {
    let request = fetch_request(asked)?;
    if bridge.newest().is_none() {
        return Err(NO_EXTENSION.to_string());
    }
    let marker = match reads(shared, request["url"].as_str().unwrap_or_default()) {
        true => Some(random_hex(16).map_err(|e| format!("no marker could be made: {e}"))?),
        false => None,
    };
    if let Some(marker) = &marker {
        locked(&bridge.markers).insert(marker.clone(), Vec::new());
    }
    let answered = bridge.command(json!({"cmd": "fetch", "request": request, "marker": marker})).await;
    // The command is over, however it ended: its marker is good for nothing any more.
    let seqs = marker.and_then(|marker| locked(&bridge.markers).remove(&marker)).unwrap_or_default();
    let mut reply = match answered {
        Ok(reply) => passed_on(reply),
        // What was recorded of a request that then failed is still worth pointing at.
        Err(error) => json!({"ok": false, "error": error}),
    };
    reply["seq"] = json!(seqs.first());
    reply["seqs"] = json!(seqs);
    reply["recorded"] = json!(!seqs.is_empty());
    Ok(reply)
}

/// `{"cmd":"bridge","op":…}`:
///
/// - `"status"` → `{"ok":true,"bridge":{"addr","connected","browser","profile","state"}}`
///   (`state`: what the extension last said of itself, its proxy switch above all)
/// - `"cookies"`, `"url"` → `{"ok":true,"cookies":[…],"header":"a=b; c=d","left_out":[…]}`
/// - `"fetch"`, `"request"` (as `compose`'s, without `proto`) →
///   `{"ok":true,"seq":N|null,"seqs":[…],"recorded":bool,"response":{"status","headers","body_b64","truncated",…},"not_set":[…],…}`
/// - `"proxy"`, `"on"`, `"hosts"` → `{"ok":true,"proxy":{…}}`
/// - `"new-token"` → `{"ok":true}`; the token is in its file and in no reply
///
/// `{"ok":false,"error":"…"}` when it cannot: no bridge, no extension connected, an
/// extension that refuses or does not answer in time.
pub(crate) async fn control(shared: &Arc<Shared>, asked: &Value) -> Value {
    let Some(bridge) = shared.bridge.as_ref() else {
        return failed("this proxy has no bridge to the Chrome extension: start it with `run --bridge`");
    };
    let relayed = |answered: Result<Value, String>| answered.map_or_else(failed, passed_on);
    match asked["op"].as_str() {
        Some("status") => {
            let mut summary = bridge.summary();
            let newest = bridge.newest();
            summary["profile"] = json!(newest.as_ref().map(|conn| conn.profile.clone()));
            summary["state"] = newest.map_or(Value::Null, |conn| locked(&conn.state).clone());
            json!({"ok": true, "bridge": summary})
        }
        Some("cookies") => match asked["url"].as_str().filter(|url| is_web_url(url)) {
            Some(url) => relayed(bridge.command(json!({"cmd": "cookies", "url": url})).await),
            None => failed("bridge cookies: \"url\" must be an absolute http:// or https:// URL"),
        },
        Some("fetch") => fetch(shared, bridge, asked).await.unwrap_or_else(failed),
        Some("proxy") => {
            let hosts: Option<Vec<&str>> = match &asked["hosts"] {
                Value::Null => Some(Vec::new()),
                Value::Array(hosts) => hosts.iter().map(|host| host.as_str().filter(|host| is_host_pattern(host))).collect(),
                _ => None,
            };
            match (asked["on"].as_bool(), hosts) {
                (Some(on), Some(hosts)) if hosts.len() <= 200 => relayed(bridge.command(json!({"cmd": "proxy", "on": on, "hosts": hosts})).await),
                (None, _) => failed("bridge proxy: \"on\" must be true or false"),
                _ => failed("bridge proxy: \"hosts\" must be a list of at most 200 host names, each `shop.example.com` or `*.example.com`"),
            }
        }
        Some("new-token") => match bridge.rotate() {
            Ok(()) => json!({"ok": true}),
            Err(e) => failed(format!("the token could not be replaced: {e}")),
        },
        _ => failed("bridge: \"op\" must be status, cookies, fetch, proxy or new-token"),
    }
}

// ---------------------------------------------------------------------------------------
// What Chrome lets an extension's request say.

/// What becomes of a header of a request that is sent through Chrome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderFate {
    /// `fetch` takes it as it is.
    Sent,
    /// `fetch` refuses it; the extension sets it with a `declarativeNetRequest` session
    /// rule that lives for this one request.
    ByRule,
    /// Chrome decides it, and why.
    Chromes(&'static str),
}

/// Request headers `fetch` refuses and a session rule sets instead. The same list is in
/// `extension/lib/headers.js`.
pub const BY_RULE: [&str; 8] = ["accept-charset", "accept-encoding", "date", "dnt", "origin", "referer", "user-agent", "via"];

/// Request headers that stay Chrome's own, each with the reason. The same list is in
/// `extension/lib/headers.js`.
pub const CHROMES: [(&str, &str); 14] = [
    ("cookie", "Chrome sends the cookies it holds for the URL"),
    ("host", "Chrome sets it from the URL"),
    ("content-length", "Chrome sets it from the body"),
    ("connection", "it belongs to Chrome's own connection"),
    ("keep-alive", "it belongs to Chrome's own connection"),
    ("transfer-encoding", "it belongs to Chrome's own connection"),
    ("upgrade", "it belongs to Chrome's own connection"),
    ("te", "it belongs to Chrome's own connection"),
    ("trailer", "it belongs to Chrome's own connection"),
    ("expect", "it belongs to Chrome's own connection"),
    ("set-cookie", "it is not a request header"),
    ("access-control-request-headers", "Chrome sets it on a preflight of its own"),
    ("access-control-request-method", "Chrome sets it on a preflight of its own"),
    ("access-control-request-private-network", "Chrome sets it on a preflight of its own"),
];

/// What becomes of the header `name: value` when the request is made by Chrome.
pub fn header_fate(name: &str, value: &str) -> HeaderFate {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with(':') {
        return HeaderFate::Chromes("Chrome makes the pseudo-headers from the method and the URL");
    }
    if lower.starts_with("sec-") {
        return HeaderFate::Chromes("Chrome sets the Sec- headers itself");
    }
    if lower.starts_with("proxy-") {
        return HeaderFate::Chromes("it belongs to Chrome's connection to the proxy");
    }
    if lower == MARKER_HEADER {
        return HeaderFate::Chromes("it is the proxy's own marker");
    }
    if let Some((_, why)) = CHROMES.iter().find(|(known, _)| *known == lower) {
        return HeaderFate::Chromes(why);
    }
    let overrides = ["x-http-method", "x-http-method-override", "x-method-override"].contains(&lower.as_str());
    let forbidden_method = value.split(',').any(|method| ["CONNECT", "TRACE", "TRACK"].iter().any(|refused| method.trim().eq_ignore_ascii_case(refused)));
    if BY_RULE.contains(&lower.as_str()) || (overrides && forbidden_method) {
        return HeaderFate::ByRule;
    }
    HeaderFate::Sent
}

/// What a request loses or leaves to Chrome when it is sent through Chrome, one line for
/// each thing, for the person to read before sending: the headers Chrome decides, what a
/// session rule sets, and what no extension can choose at all. `proto` is the HTTP version
/// the draft asks for, when it asks.
pub fn chrome_limits(headers: &[(String, String)], proto: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut by_rule = Vec::new();
    for (name, value) in headers {
        match header_fate(name, value) {
            HeaderFate::Chromes(why) => lines.push(format!("{name} is not sent as written: {why}.")),
            HeaderFate::ByRule => by_rule.push(name.as_str()),
            HeaderFate::Sent => {}
        }
        let lower = name.to_ascii_lowercase();
        if seen.contains(&lower) && !lines.iter().any(|line| line.starts_with(&format!("{name} is sent once"))) {
            lines.push(format!("{name} is sent once: Chrome joins the lines of one name into one, with commas."));
        }
        seen.push(lower);
    }
    if !by_rule.is_empty() {
        lines.push(format!(
            "{} cannot be set by fetch; the extension sets {} with a rule that lives for this one request.",
            by_rule.join(", "),
            if by_rule.len() == 1 { "it" } else { "them" }
        ));
    }
    if let Some(proto) = proto {
        lines.push(format!("The HTTP version ({proto}) is not yours to choose: Chrome speaks what it agrees on with the site, HTTP/3 where it can."));
    }
    lines.push("The order and spelling of the header lines are Chrome's, and it adds its own (User-Agent, Accept-Language, Sec-Fetch-*, client hints).".to_string());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_the_accept_key_are_the_standards() {
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex(&sha1(&[b'a'; 200])), "e61cfffe0d9195a525fc6cf06ca2d77119c24a40");
        // RFC 6455, 1.3.
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn hmac_is_the_standards() {
        // RFC 4231, test cases 2 and 6 (a key longer than a block).
        assert_eq!(hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn a_proof_is_good_for_its_role_its_fields_and_its_token_only() {
        let token = "ab".repeat(32);
        let (challenge, nonce) = ("c0".repeat(32), "00112233445566778899aabbccddeeff");
        let mac = proof(&token, "client", &[&challenge, nonce, "p1"]);
        assert_eq!(mac.len(), 64);
        assert_eq!(mac, hex(&hmac_sha256(token.as_bytes(), format!("geist-bridge-v2|client|{challenge}|{nonce}|p1").as_bytes())));
        assert_ne!(mac, proof(&token, "server", &[&challenge, nonce, "p1"]));
        assert_ne!(mac, proof(&token, "client", &[&challenge, "00112233445566778899aabbccddeef0", "p1"]));
        assert_ne!(mac, proof(&token, "client", &[&"d0".repeat(32), nonce, "p1"]));
        assert_ne!(mac, proof(&token, "client", &[&challenge, nonce, "p2"]));
        assert_ne!(mac, proof(&"cd".repeat(32), "client", &[&challenge, nonce, "p1"]));
        assert!(ct_eq(mac.as_bytes(), mac.clone().as_bytes()));
        assert!(!ct_eq(mac.as_bytes(), &mac.as_bytes()[..63]));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn the_marker_line_is_taken_out_of_a_head_and_nothing_else() {
        let mut raw = b"GET / HTTP/1.1\r\nHost: a\r\nX-Geist-Bridge-Fetch:  abc \r\nAccept: */*\r\n\r\n".to_vec();
        strip_line(&mut raw, MARKER_HEADER, "abc");
        assert_eq!(raw, b"GET / HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n");
        let before = raw.clone();
        strip_line(&mut raw, MARKER_HEADER, "abc");
        assert_eq!(raw, before);
        let mut other = b"GET / HTTP/1.1\r\nx-geist-bridge-fetch: zzz\r\n\r\n".to_vec();
        strip_line(&mut other, MARKER_HEADER, "abc");
        assert_eq!(other, b"GET / HTTP/1.1\r\nx-geist-bridge-fetch: zzz\r\n\r\n");
    }

    #[test]
    fn only_an_extensions_origin_is_one() {
        assert!(is_extension_origin("chrome-extension://abcdefghijklmnopabcdefghijklmnop"));
        for origin in ["chrome-extension://", "chrome-extension://abcdefghijklmnopabcdefghijklmnop/", "chrome-extension://ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP", "https://chrome-extension://abcdefghijklmnopabcdefghijklmnop", "null", ""] {
            assert!(!is_extension_origin(origin), "{origin}");
        }
    }

    #[test]
    fn host_patterns_are_names_and_nothing_that_could_be_code() {
        for ok in ["shop.test", "*.cdn.test", "localhost", "a-b.example.com", "xn--bcher-kva.example"] {
            assert!(is_host_pattern(ok), "{ok}");
        }
        for bad in ["", "*", "*.", "shop.test/", "shop.test:443", "a..b", "-a.test", "a b", "shop.test\"", "*.*.test", "sh*p.test", "ü.test"] {
            assert!(!is_host_pattern(bad), "{bad}");
        }
    }

    #[test]
    fn every_header_has_its_fate() {
        assert_eq!(header_fate("X-Api-Key", "1"), HeaderFate::Sent);
        assert_eq!(header_fate("Accept", "*/*"), HeaderFate::Sent);
        assert_eq!(header_fate("Authorization", "Bearer x"), HeaderFate::Sent);
        assert_eq!(header_fate("Origin", "https://a.test"), HeaderFate::ByRule);
        assert_eq!(header_fate("referer", "https://a.test/"), HeaderFate::ByRule);
        assert_eq!(header_fate("User-Agent", "curl/8"), HeaderFate::ByRule);
        assert_eq!(header_fate("X-HTTP-Method-Override", "PUT"), HeaderFate::Sent);
        assert_eq!(header_fate("X-HTTP-Method-Override", "trace"), HeaderFate::ByRule);
        for chromes in ["Cookie", "Host", "content-length", "Sec-Fetch-Site", "sec-ch-ua", "Proxy-Authorization", ":authority", "Connection", MARKER_HEADER] {
            assert!(matches!(header_fate(chromes, "x"), HeaderFate::Chromes(_)), "{chromes}");
        }
    }

    #[test]
    fn the_limits_name_what_is_lost_before_it_is() {
        let headers = [("Cookie", "a=b"), ("Origin", "https://a.test"), ("X-A", "1"), ("X-A", "2"), ("Sec-Fetch-Mode", "navigate")].map(|(n, v)| (n.to_string(), v.to_string()));
        let lines = chrome_limits(&headers, Some("http/1.1"));
        let all = lines.join("\n");
        assert!(all.contains("Cookie is not sent as written: Chrome sends the cookies it holds for the URL."), "{all}");
        assert!(all.contains("Sec-Fetch-Mode is not sent as written"), "{all}");
        assert!(all.contains("Origin cannot be set by fetch; the extension sets it with a rule"), "{all}");
        assert!(all.contains("X-A is sent once"), "{all}");
        assert!(all.contains("The HTTP version (http/1.1) is not yours to choose"), "{all}");
        assert!(all.contains("order and spelling"), "{all}");
        assert_eq!(chrome_limits(&[], None).len(), 1, "what no request can choose is always said");
    }

    /// The extension decides at the moment of sending, the window says beforehand: both
    /// from one list, kept twice.
    #[test]
    fn the_extension_has_the_same_lists() {
        let js = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../extension/lib/headers.js")).unwrap();
        let list = |name: &str| -> Vec<String> {
            let start = js.find(&format!("export const {name} = [")).unwrap_or_else(|| panic!("{name} is not in headers.js"));
            let body = &js[start..start + js[start..].find("];").unwrap()];
            body.split('\'').skip(1).step_by(2).map(str::to_string).collect()
        };
        assert_eq!(list("BY_RULE"), BY_RULE);
        assert_eq!(list("CHROMES"), CHROMES.map(|(name, _)| name));
        assert!(js.contains(&format!("'{MARKER_HEADER}'")));
    }
}
