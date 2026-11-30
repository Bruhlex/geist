//! The control socket: a Unix socket (mode 0600) on which a running proxy answers one JSON
//! object per line.
//!
//! - `{"cmd":"status"}` → `{"ok":true,"pid":…,"http":"…","socks":"…"|null,"session":"…","exchanges":N,"upstream":"…","recording":true|false,"api":"http://127.0.0.1:7777"|null,"system_proxy":true|false}`
//!   plus `"bridge":{"addr":"127.0.0.1:7778","connected":true|false,"browser":"Chrome 149"|null}|null`
//!   (`system_proxy`: the system's proxy settings were pointed at this proxy's HTTP port and
//!   not put back yet, as far as the saved state in the proxy's config directory says; see
//!   [`crate::sysproxy`]. The system itself is not asked), and
//!   `"wireguard":{"addr":"0.0.0.0:51820","peers":[{"name":"iPhone","address":"10.77.0.2","last_handshake":"…"|null,"rx":N,"tx":N}]}|null`
//!   (the WireGuard endpoint of this run, [`crate::wg`]: `rx` and `tx` are bytes of IP
//!   packets from and to the device; no key is ever part of it)
//! - `{"cmd":"record","on":true|false}` → recording is switched on or off
//!   ([`crate::session::Session::set_recording`]), then `{"ok":true,"recording":true|false}`;
//!   without an `on` that is `true` or `false`, `{"ok":false,"error":"…"}` and nothing changes
//! - `{"cmd":"rules","op":"get"}` → `{"ok":true,"rules":{…}}`: the rule set in force
//!   ([`crate::rules`]), as the rule file has it, every field written out
//! - `{"cmd":"rules","op":"set","rules":{…}}` → every rule is checked, the set replaces the
//!   one in force for every request that begins from then on and is written to the rule
//!   file, then `{"ok":true}`; when a rule is wrong (or the file cannot be written),
//!   `{"ok":false,"error":"rewrite#1: …"}` naming it, and the old rules stay in force
//! - `{"cmd":"breakpoints","op":"list"}` → `{"ok":true,"held":[{"id":7,"seq":12,"phase":"request"|"response","since":"…","head":{…},"body_b64":"…"|null,"body_too_large":false,…}]}`:
//!   the exchanges that breakpoints hold now ([`crate::rules::hold`]), the one held longest
//!   first. `head` is what can be changed — `{"method","url","headers"}` at the request,
//!   `{"status","headers"}` at the response — and `body_b64` the body, when it was read
//!   whole (without its content coding when `body_decoded_from` names one; `null` and
//!   `body_too_large` when it is larger than is held). Beside them: `rule`, the
//!   breakpoint, and `method` and `url`, the request the exchange is
//! - `{"cmd":"breakpoints","op":"resume","id":7,"edit":null|{"method","url","status","headers":[["n","v"]],"body_b64"}}`
//!   → the exchange goes on, as it is or with what the edit names (every field of it may
//!   be left out), then `{"ok":true}`; `{"ok":false,"error":"…"}` when nothing is held
//!   under that id, or the edit cannot be made — the exchange then stays held
//! - `{"cmd":"breakpoints","op":"abort","id":7}` → the exchange ends where it is held
//!   (nothing is sent to the site, or nothing to the client), then `{"ok":true}`
//! - `{"cmd":"repeat","seq":12,"count":1,"concurrency":1,"delay_ms":0}` → the request of
//!   exchange 12 is sent again ([`crate::replay`]), then `{"ok":true,"seqs":[…]}`: the new
//!   exchanges' numbers, once the last of them has begun (`count`, `concurrency` and
//!   `delay_ms` may be left out: 1, 1, 0)
//! - `{"cmd":"compose","request":{"method","url","headers":[["n","v"]],"body_b64":null|"…","proto":null|"h2"|"http/1.1"},"identity":null|"mirror:CONN"|"profile:NAME"|"plain"}`
//!   → the request is sent as given, then `{"ok":true,"seq":N}` once its exchange has begun
//!   (the answer is not waited for: it is in the session, and on `attach`, when it comes).
//!   `"from":SEQ` beside a null identity: as the client of that recorded exchange
//! - both answer `{"ok":false,"error":"…"}` and send nothing when they cannot: an exchange
//!   or connection that is not there, a URL that cannot be requested, an unknown profile, a
//!   limit exceeded, recording switched off
//! - `{"cmd":"bridge","op":"status"|"cookies"|"fetch"|"proxy"|"new-token",…}` → relayed to the
//!   Chrome extension that is connected to the bridge ([`crate::bridge::control`]);
//!   `{"ok":false,"error":"no Chrome extension is connected"}` when there is none. A `fetch`
//!   can be asked for here and nowhere else
//! - `{"cmd":"stop"}` → the proxy shuts down and the socket is removed, then `{"ok":true}`
//! - `{"cmd":"attach"}` → `{"ok":true}`, then every index line as it is written (exchanges
//!   beginning and ending, tunnels, connections, recording switched off or on), until the
//!   client disconnects (`{"kind":"lagged","missed":N}` when it read too slowly to get all)
//! - anything else → `{"ok":false,"error":"unknown command"}`
//!
//! The other half of the file is the client side, blocking, for the command line.

use std::io::{self, BufRead, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast::error::RecvError;

use crate::listener::Shared;

/// `/tmp/geist-<http port>.sock`. Short on purpose: the path of a Unix socket is
/// limited to about a hundred bytes.
pub fn default_control_path(port: u16) -> PathBuf {
    PathBuf::from(format!("/tmp/geist-{port}.sock"))
}

/// Binds the control socket. A socket file nobody answers on (a proxy that was killed) is
/// replaced; one that answers means a proxy is running there; anything that is not a socket
/// is an error and stays.
pub(crate) fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Ok(found) = std::fs::symlink_metadata(path) {
        // Only a socket is ever replaced: the path comes from the command line, and
        // whatever else is there is somebody's file.
        if !found.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("control socket {}: something that is not a socket is already there; it is left alone", path.display()),
            ));
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("a proxy is already running on this port: its control socket {} answers", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    let listener =
        UnixListener::bind(path).map_err(|e| io::Error::new(e.kind(), format!("control socket {}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Answers control connections until the proxy has stopped. These tasks are not among the
/// ones a stop ends: one of them is doing the stopping.
pub(crate) fn spawn(listener: UnixListener, shared: Arc<Shared>) {
    tokio::spawn(async move {
        let mut stopped = shared.stopped.subscribe();
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        tokio::spawn(serve(stream, shared.clone()));
                    }
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                },
                _ = until_stopped(&mut stopped) => return,
            }
        }
    });
}

/// Returns once the proxy has stopped.
pub(crate) async fn until_stopped(stopped: &mut tokio::sync::watch::Receiver<bool>) {
    // The guard `wait_for` hands back is dropped here, before anyone awaits again.
    let _ = stopped.wait_for(|stopped| *stopped).await;
}

async fn serve(stream: UnixStream, shared: Arc<Shared>) {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut stopped = shared.stopped.subscribe();
    while let Ok(Some(line)) = lines.next_line().await {
        let asked = serde_json::from_str::<Value>(&line).unwrap_or(Value::Null);
        let command = asked.get("cmd").and_then(|cmd| cmd.as_str());
        let reply = match command {
            Some("status") => json!({
                "ok": true,
                "pid": std::process::id(),
                "http": shared.http_addr.to_string(),
                "socks": shared.socks_addr.map(|addr| addr.to_string()),
                "session": shared.session.dir().to_string_lossy(),
                "exchanges": shared.session.count(),
                "upstream": shared.upstream.label(),
                "recording": shared.session.recording(),
                "api": shared.api.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|api| format!("http://{}", api.addr())),
                // One small file read, when there is one.
                "system_proxy": crate::sysproxy::points_at(&shared.config_dir, shared.http_addr),
                // Where the Chrome extension connects and whether one has; never its token.
                "bridge": crate::bridge::status(&shared),
                // Where devices join and who they are; never a key.
                "wireguard": crate::wg::stack::status(&shared),
            }),
            // Answered once the proxy has stopped: listeners closed, connections ended,
            // exchanges in flight written, the socket file gone.
            Some("record") => match asked.get("on").and_then(|on| on.as_bool()) {
                Some(on) => {
                    shared.session.set_recording(on);
                    json!({"ok": true, "recording": shared.session.recording()})
                }
                None => json!({"ok": false, "error": "record: \"on\" must be true or false"}),
            },
            Some("rules") => rules(&shared, &asked),
            Some("breakpoints") => breakpoints(&shared, &asked),
            Some("repeat") => crate::replay::control_repeat(&shared, &asked).await,
            Some("compose") => crate::replay::control_compose(&shared, &asked).await,
            Some("bridge") => crate::bridge::control(&shared, &asked).await,
            Some("stop") => {
                crate::shutdown_then(&shared, async {
                    let _ = write.write_all(b"{\"ok\":true}\n").await;
                    let _ = write.flush().await;
                })
                .await;
                return;
            }
            Some("attach") => {
                // Subscribed before the answer: whoever has read `ok` misses no line.
                let mut index = shared.session.subscribe();
                if write.write_all(b"{\"ok\":true}\n").await.is_err() {
                    return;
                }
                loop {
                    let line = tokio::select! {
                        line = index.recv() => match line {
                            Ok(line) => line,
                            Err(RecvError::Lagged(missed)) => json!({"kind": "lagged", "missed": missed}).to_string(),
                            Err(RecvError::Closed) => return,
                        },
                        // Attached clients only listen: anything from them is the end.
                        _ = lines.next_line() => return,
                        _ = until_stopped(&mut stopped) => return,
                    };
                    if write.write_all(format!("{line}\n").as_bytes()).await.is_err() {
                        return;
                    }
                }
            }
            _ => json!({"ok": false, "error": "unknown command"}),
        };
        if write.write_all(format!("{reply}\n").as_bytes()).await.is_err() {
            return;
        }
    }
}

/// `{"cmd":"rules","op":"get"}` and `{"cmd":"rules","op":"set","rules":{…}}`.
fn rules(shared: &Shared, asked: &Value) -> Value {
    let refused = |error: String| json!({"ok": false, "error": error});
    match asked.get("op").and_then(|op| op.as_str()) {
        Some("get") => json!({"ok": true, "rules": shared.rules().rules().to_json()}),
        Some("set") => {
            let Some(given) = asked.get("rules") else {
                return refused("rules: \"set\" needs \"rules\": the whole rule set, as the rule file has it".to_string());
            };
            match crate::rules::Rules::from_json(given).and_then(|rules| shared.set_rules(rules)) {
                Ok(()) => json!({"ok": true}),
                Err(error) => refused(error),
            }
        }
        _ => refused("rules: \"op\" must be \"get\" or \"set\"".to_string()),
    }
}

/// `{"cmd":"breakpoints","op":"list"|"resume"|"abort",…}`.
fn breakpoints(shared: &Shared, asked: &Value) -> Value {
    let refused = |error: String| json!({"ok": false, "error": error});
    let id = || asked.get("id").and_then(|id| id.as_u64()).ok_or_else(|| "breakpoints: \"id\" must be the number of a held exchange, as `list` shows it".to_string());
    match asked.get("op").and_then(|op| op.as_str()) {
        Some("list") => json!({"ok": true, "held": shared.holds.list().iter().map(|held| held.to_json()).collect::<Vec<_>>()}),
        Some("resume") => {
            let edit = match asked.get("edit") {
                None | Some(Value::Null) => Ok(None),
                Some(edit) => crate::rules::Edit::from_json(edit).map(Some),
            };
            match id().and_then(|id| Ok((id, edit?))).and_then(|(id, edit)| shared.holds.resume_checked(id, edit)) {
                Ok(()) => json!({"ok": true}),
                Err(error) => refused(format!("breakpoints: {error}")),
            }
        }
        Some("abort") => match id() {
            Ok(id) if shared.holds.abort(id) => json!({"ok": true}),
            Ok(id) => refused(format!("breakpoints: nothing is held under id {id}: it was resumed or aborted already, its time ran out, or its client went away")),
            Err(error) => refused(error),
        },
        _ => refused("breakpoints: \"op\" must be \"list\", \"resume\" or \"abort\"".to_string()),
    }
}

fn connect(path: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    std::os::unix::net::UnixStream::connect(path)
        .map_err(|e| io::Error::new(e.kind(), format!("no proxy answers on the control socket {}: {e}", path.display())))
}

/// Sends one command to a running proxy and returns its reply. Blocking.
pub fn request(path: &Path, command: &str) -> io::Result<Value> {
    request_json(path, &json!({"cmd": command}))
}

/// Sends one command with what it needs beside its name (`{"cmd":"record","on":false}`)
/// to a running proxy and returns its reply. Blocking.
pub fn request_json(path: &Path, command: &Value) -> io::Result<Value> {
    let mut stream = connect(path)?;
    stream.write_all(format!("{command}\n").as_bytes())?;
    let mut reply = String::new();
    io::BufReader::new(stream).read_line(&mut reply)?;
    serde_json::from_str(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("control socket reply {reply:?}: {e}")))
}

/// Attaches to a running proxy and hands `on_line` every index line as it is written,
/// until the proxy stops or `on_line` returns false. Blocking.
pub fn attach(path: &Path, mut on_line: impl FnMut(&str) -> bool) -> io::Result<()> {
    let mut stream = connect(path)?;
    stream.write_all(b"{\"cmd\":\"attach\"}\n")?;
    let mut lines = io::BufReader::new(stream).lines();
    match lines.next() {
        Some(Ok(first)) if first.contains("\"ok\":true") => {}
        Some(Ok(first)) => return Err(io::Error::other(format!("the proxy refused to attach: {first}"))),
        Some(Err(e)) => return Err(e),
        None => return Err(io::Error::other("the proxy closed the control socket")),
    }
    for line in lines {
        if !on_line(&line?) {
            break;
        }
    }
    Ok(())
}
