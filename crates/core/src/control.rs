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
//!   packets from and to the device; no key is ever part of it), and
//!   `"quic":{"h3":"127.0.0.1:9999"|null,"connections":N,"handshaking":N}|null` (the QUIC
//!   side, [`crate::quic`], once something needed it: `h3` is the `--h3` listener), and
//!   `"auto_save":{"dir":"…","keep":N|null,"max_bytes":N|null,"own":true|false,"removed":N,"removed_bytes":N,"error":null|"…"}|null`
//!   (the limits on the proxy's old sessions, [`crate::autosave`]; `null` without any) and
//!   `"mirror":{"to":"…","ok":true|false,"error":null|"…","pending":N,"copied":N}|null` (the
//!   copy of the session, [`crate::replica`]), and
//!   `"reverse":[{"listen":"127.0.0.1:8443","target":"https://api.shop.example","keep_host":false,"name":"api.shop.example"}]`
//!   and `"forward":[{"listen":"127.0.0.1:5433","target":"db.internal:5432"}]` (the reverse
//!   proxies and port forwards, [`crate::reverse`]; empty without any), and
//!   `"allow":["192.168.1.0/24"],"refused":{"198.51.100.7":3},"refused_others":0` (`--allow`,
//!   and the clients from the network it closed on, by address, [`crate::access`])
//! - `{"cmd":"record","on":true|false}` → recording is switched on or off
//!   ([`crate::session::Session::set_recording`]), then `{"ok":true,"recording":true|false}`;
//!   without an `on` that is `true` or `false`, `{"ok":false,"error":"…"}` and nothing changes
//! - `{"cmd":"rules","op":"get"}` → `{"ok":true,"rules":{…}}`: the rule set in force
//!   ([`crate::rules`]), as the rule file has it, every field written out
//! - `{"cmd":"rules","op":"set","rules":{…}}` → every rule is checked, the set replaces the
//!   one in force for every request that begins from then on and is written to the rule
//!   file, then `{"ok":true}`; when a rule is wrong (or the file cannot be written),
//!   `{"ok":false,"error":"rewrite#1: …"}` naming it, and the old rules stay in force
//! - `{"cmd":"breakpoints","op":"list"}` → `{"ok":true,"held":[{"id":7,"seq":12,"phase":"request"|"response","since":"…","head":{…},"body_length":N|null,"body_too_large":false,…}]}`:
//!   the exchanges that breakpoints hold now ([`crate::rules::hold`]), the one held longest
//!   first. `head` is what can be changed — `{"method","url","headers"}` at the request,
//!   `{"status","headers"}` at the response — and `body_length` how long the body is, when
//!   it was read whole (`null` and `body_too_large` when it is larger than is held). The
//!   body is not in the list (a window asks for it every two seconds while anything is
//!   held): `body` gives it. Beside them: `rule`, the breakpoint, `method` and `url`, the
//!   request the exchange is, `body_decoded_from`, and `timeout_ms`, how long after
//!   `since` it goes on by itself when nobody answers
//! - `{"cmd":"breakpoints","op":"body","id":7}` → `{"ok":true,"id":7,"body_b64":"…"|null,"body_too_large":false,"body_decoded_from":null|"gzip"}`:
//!   the body of what is held under that id, as it would go on (without its content coding
//!   when `body_decoded_from` names one)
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
//! - `{"cmd":"wireguard","op":"peers"}` → `{"ok":true,"state":"…/wireguard.json","addr":"0.0.0.0:51820","endpoint":"192.168.1.5:51820"|null,"endpoint_chosen":"…"|null,"peers":[{"name","address","created","last_handshake":"…"|null,"rx":N,"tx":N}]}`:
//!   the devices of this run's WireGuard endpoint ([`crate::wg`]), the state file they are
//!   kept in, and what their profiles name as the endpoint (and how that was chosen)
//! - `{"cmd":"wireguard","op":"add","name":"iPhone"}` → a device is made (a key pair and an
//!   address in the tunnel) and answered from then on, then `{"ok":true,"state":"…","peer":{"name","address","created"}}`;
//!   `{"cmd":"wireguard","op":"remove","name":"iPhone"}` → it is a peer no more, its
//!   connections are reset, then `{"ok":true,"state":"…"}`. A running proxy is told this
//!   way: a state file changed behind its back it would not read again
//! - `{"cmd":"wireguard","op":"profile","name":"iPhone","endpoint":null|"HOST:PORT"}` →
//!   `{"ok":true,"state":"…","endpoint":"…","profile":"[Interface]\n…"}`: the text the device
//!   joins with. **It holds the device's private key**; this is the one request that is
//!   answered with a key, and `status` and `peers` never are
//! - each of the four answers `{"ok":false,"error":"wireguard: …"}` when it cannot: a proxy
//!   without WireGuard, a name that is not one or is taken, a device that is not there
//! - `{"cmd":"wireguard","op":"on","listen":null|"0.0.0.0:51820","host":null|"HOST"}` →
//!   WireGuard is switched on for the proxy that runs, as `run --wireguard` has it: the UDP
//!   port is bound (`listen`, else every interface on port 51820), the devices are those of
//!   the state file in the configuration directory (made when there is none), and profiles
//!   name `host` (else as `run` chooses it). Then `{"ok":true,"addr":"…","endpoint":"…"|null,"endpoint_chosen":"…"|null,"warning":"…"|null}`:
//!   `warning` is what `run --wireguard` says on stderr when the port is open to the
//!   network. **Whoever asks says that warning to a person before asking**: this opens a
//!   port to the network
//! - `{"cmd":"wireguard","op":"off"}` → the endpoint is closed, every connection of every
//!   device is reset, the proxy goes on; then `{"ok":true}`. The devices stay in the state
//!   file for the next time
//! - both answer `{"ok":false,"error":"wireguard: …"}` and change nothing when they cannot:
//!   it is on (or off) already, an address that is no address or cannot be bound, a host
//!   that cannot stand in a profile, a state file that cannot be read
//! - `{"cmd":"browser","op":"status"}` → `{"ok":true,"running":{"pid","executable","browser","profile","mode":"hosts"|"all","hosts":[…],"url","since"}|null,"profile":"…/browser-profile","owner":{…}|null,"port":N,"at":"127.0.0.1:P"|null,"default_executable":"…"|null,"h3_hosts":[…],"last":{…}|null,"updater_note":"…"}`:
//!   the browser this proxy launched ([`crate::browser`]), the profile's lock (`owner`:
//!   which proxy launched the browser on it), and what a launch would take (`at`: where the
//!   browser is sent; `h3_hosts`: the hosts whose responses offered HTTP/3 in this run, and
//!   the last launch's)
//! - `{"cmd":"browser","op":"launch","executable":null|PATH,"h3_hosts":null|["host",…],"h3_all":false,"url":null|URL,"take_over":false}`
//!   → the browser (Google Chrome, Chromium or Chrome for Testing, by its bundle) is started
//!   with the recipe of the stage 6 findings (its profile in the configuration directory,
//!   every host it looks up sent to this proxy's HTTP port on its loopback address, the CA
//!   pinned), the `--h3` listener switched on at the same address and port when there is
//!   none; then `{"ok":true,"pid":N,…,"args":[…],"said":"…","h3":"127.0.0.1:P","notes":[…]}`.
//!   A browser left on the profile by a proxy that is gone is ended first (a note says so);
//!   another running proxy's is refused unless `take_over`. `null` hosts: those of `status`.
//!   One at a time; `{"ok":false,"error":"browser: …"}` when one runs, the program is not
//!   there or not such a browser, a host or the page is not one, the ports do not go
//!   together, or HTTP/3 everywhere is asked beside `--passthrough` or `--focus`
//! - `{"cmd":"browser","op":"quit"}` → SIGTERM to the browser, a wait, then what is left that
//!   names its profile as its own is ended (not when another running proxy has the profile:
//!   its browser is refused to a proxy that launched none);
//!   `{"ok":true,"quit":{"pid","how","leftovers":[{"pid","command","ended"}]}|null}`
//! - `{"cmd":"stop"}` → the proxy shuts down and the socket is removed, then `{"ok":true}`
//! - `{"cmd":"attach"}` → `{"ok":true}`, then every index line as it is written (exchanges
//!   beginning and ending, tunnels, connections, recording switched off or on), until the
//!   client disconnects (`{"kind":"lagged","missed":N}` when it read too slowly to get all)
//! - anything else → `{"ok":false,"error":"unknown command"}`
//!
//! The other half of the file is the client side, blocking, for the command line and the
//! window. It talks only to a socket of this user's: the socket file and the process that
//! answers on it ([`peer_uid`]) must both belong to the user it runs as ([`connect`]). The
//! default socket is in a directory only this user can enter ([`default_control_path`]).

use std::io::{self, BufRead, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast::error::RecvError;

use crate::listener::Shared;

/// The longest path a Unix socket can have: `sun_path` less its closing NUL.
const SOCKET_PATH_MAX: usize = if cfg!(target_os = "macos") { 103 } else { 107 };

/// `geist-<http port>.sock` in a directory only this user can enter: `$TMPDIR` when
/// it is set, is a directory of this user's that nobody else may enter (on macOS it is, per
/// user and mode 0700) and the whole path fits a Unix socket's (at most 103 bytes on
/// macOS); else the configuration directory ([`crate::ca::default_config_dir`]). Never a
/// directory every user can write to, such as `/tmp`: whoever made a socket there first
/// would be the "proxy" every client talks to.
pub fn default_control_path(port: u16) -> PathBuf {
    control_path_in(port, std::env::var_os("TMPDIR").map(PathBuf::from).as_deref(), &crate::ca::default_config_dir(), current_uid())
}

/// [`default_control_path`], from the candidates given and as the user `me`.
pub(crate) fn control_path_in(port: u16, tmpdir: Option<&Path>, config_dir: &Path, me: Option<u32>) -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    let name = format!("geist-{port}.sock");
    let private = |dir: &Path| {
        std::fs::metadata(dir).is_ok_and(|found| found.is_dir() && Some(found.uid()) == me && found.mode() & 0o077 == 0)
    };
    match tmpdir.filter(|dir| private(dir)).map(|dir| dir.join(&name)) {
        Some(path) if path.as_os_str().len() <= SOCKET_PATH_MAX => path,
        _ => config_dir.join(name),
    }
}

/// The user this process acts as. `None` where it is not asked (systems other than macOS):
/// there the owner of a socket is not checked.
pub(crate) fn current_uid() -> Option<u32> {
    #[cfg(target_os = "macos")]
    return Some(unsafe { libc::geteuid() });
    #[cfg(not(target_os = "macos"))]
    None
}

/// The user of the process at the other end of a Unix socket (`getpeereid`). `None` where it
/// is not asked (systems other than macOS).
pub(crate) fn peer_uid(stream: &std::os::unix::net::UnixStream) -> io::Result<Option<u32>> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let (mut uid, mut gid) = (0, 0);
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(uid))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = stream;
        Ok(None)
    }
}

/// Whether a control socket is this user's: its file (`file_uid`) and the process that
/// answers on it (`peer_uid`) both belong to `me`. Anything else is refused, whatever it
/// says: it could hand out its own WireGuard profiles and take every request sent to it.
fn check_owner(path: &Path, file_uid: u32, peer_uid: Option<u32>, me: Option<u32>) -> io::Result<()> {
    let Some(me) = me else { return Ok(()) };
    let refused = |what: String| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("control socket {}: {what}, not to you (user {me}): it is not used", path.display()),
        ))
    };
    if file_uid != me {
        return refused(format!("the socket file belongs to another user (user {file_uid})"));
    }
    match peer_uid {
        Some(peer) if peer != me => refused(format!("the process answering on it belongs to another user (user {peer})")),
        _ => Ok(()),
    }
}

/// Binds the control socket. A socket file nobody answers on (a proxy that was killed) is
/// replaced; one that answers means a proxy is running there; anything that is not a socket
/// is an error and stays.
pub(crate) fn bind(path: &Path) -> io::Result<UnixListener> {
    bind_as(path, current_uid())
}

fn bind_as(path: &Path, me: Option<u32>) -> io::Result<UnixListener> {
    if let Ok(found) = std::fs::symlink_metadata(path) {
        // Only a socket is ever replaced: the path comes from the command line, and
        // whatever else is there is somebody's file.
        if !found.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("control socket {}: something that is not a socket is already there; it is left alone", path.display()),
            ));
        }
        // Nor is another user's socket, answering or not: nothing is said to it either.
        check_owner(path, std::os::unix::fs::MetadataExt::uid(&found), None, me)?;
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
                "quic": shared.quic.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|quic| quic.status()),
                // How many old sessions are kept, and what was removed (`--auto-save-…`).
                "auto_save": crate::autosave::status(&shared),
                // Where the session is copied to, and whether that works (`--mirror`).
                "mirror": shared.replica.as_ref().map(|replica| replica.status()),
                // The reverse proxies and port forwards: where they listen, where they send.
                "reverse": shared.reverse.iter().map(|listening| json!({
                    "listen": listening.addr.to_string(),
                    "target": listening.spec.target.url(),
                    "keep_host": listening.spec.keep_host,
                    "name": listening.spec.leaf_name(),
                })).collect::<Vec<_>>(),
                "forward": shared.forward.iter().map(|forwarding| json!({"listen": forwarding.addr.to_string(), "target": forwarding.spec.target()})).collect::<Vec<_>>(),
                // `--allow`, and the clients it refused, by address.
                "allow": shared.allow.iter().map(|cidr| cidr.to_string()).collect::<Vec<_>>(),
                "refused": shared.refused.status().0,
                "refused_others": shared.refused.status().1,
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
            Some("wireguard") => crate::wg::stack::control(&shared, &asked).await,
            Some("browser") => crate::browser::control(&shared, &asked).await,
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
        Some("list") => {
            // How long each is held when nobody answers: with `since`, when it goes on by itself.
            let timeout_ms = u64::try_from(shared.holds.timeout().as_millis()).unwrap_or(u64::MAX);
            let held: Vec<Value> = shared
                .holds
                .list()
                .iter()
                .map(|held| {
                    let mut held = held.to_json();
                    held["timeout_ms"] = timeout_ms.into();
                    held
                })
                .collect();
            json!({"ok": true, "held": held})
        }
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
        Some("body") => match id() {
            Ok(id) => match shared.holds.get(id) {
                // Encoded here, with the holds' lock long let go of.
                Some(held) => {
                    let mut reply = held.body_json();
                    reply["ok"] = true.into();
                    reply
                }
                None => refused(format!("breakpoints: nothing is held under id {id}: it was resumed or aborted already, its time ran out, or its client went away")),
            },
            Err(error) => refused(error),
        },
        Some("abort") => match id() {
            Ok(id) if shared.holds.abort(id) => json!({"ok": true}),
            Ok(id) => refused(format!("breakpoints: nothing is held under id {id}: it was resumed or aborted already, its time ran out, or its client went away")),
            Err(error) => refused(error),
        },
        _ => refused("breakpoints: \"op\" must be \"list\", \"body\", \"resume\" or \"abort\"".to_string()),
    }
}

pub fn connect(path: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    connect_as(path, current_uid())
}

/// Connects to the control socket at `path` when it is this user's: the socket file is
/// looked at before anything is sent, the process that answers on it ([`peer_uid`]) once
/// connected; another user's is refused (`PermissionDenied`) and told nothing. Every client
/// of this module, and the window, connects through here.
fn connect_as(path: &Path, me: Option<u32>) -> io::Result<std::os::unix::net::UnixStream> {
    let nobody = |e: io::Error| io::Error::new(e.kind(), format!("no proxy answers on the control socket {}: {e}", path.display()));
    let file_uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(path).map_err(nobody)?);
    check_owner(path, file_uid, None, me)?;
    let stream = std::os::unix::net::UnixStream::connect(path).map_err(nobody)?;
    check_owner(path, file_uid, peer_uid(&stream)?, me)?;
    Ok(stream)
}

/// How long a proxy is given to take a command and to answer it. A proxy that is suspended
/// or stuck has its socket bound and says nothing: whoever asks must not wait for good.
pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// A read or write that ran into its timeout, in words: the system only says "would block".
fn unanswered(path: &Path, within: std::time::Duration, e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the proxy on the control socket {} did not answer within {} s: it is bound and says nothing (suspended, or stuck)", path.display(), within.as_secs_f32()),
        ),
        _ => e,
    }
}

/// Sends one command to a running proxy and returns its reply. Blocking, for at most
/// [`REQUEST_TIMEOUT`].
pub fn request(path: &Path, command: &str) -> io::Result<Value> {
    request_json(path, &json!({"cmd": command}))
}

/// Sends one command with what it needs beside its name (`{"cmd":"record","on":false}`)
/// to a running proxy and returns its reply. Blocking, for at most [`REQUEST_TIMEOUT`]:
/// a proxy that takes the command and does not answer in that time is an error
/// (`TimedOut`). For a command whose answer legitimately takes long, see
/// [`request_json_within`].
pub fn request_json(path: &Path, command: &Value) -> io::Result<Value> {
    request_json_within(path, command, Some(REQUEST_TIMEOUT))
}

/// [`request_json`] with the time the proxy is given to answer: `None` waits for as long
/// as it takes, which is right for `repeat` (answered when the last repetition has begun)
/// and `stop` (answered when the proxy has stopped). The command itself is always written
/// under [`REQUEST_TIMEOUT`].
pub fn request_json_within(path: &Path, command: &Value, within: Option<std::time::Duration>) -> io::Result<Value> {
    let mut stream = connect(path)?;
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    stream.set_read_timeout(within)?;
    stream.write_all(format!("{command}\n").as_bytes()).map_err(|e| unanswered(path, REQUEST_TIMEOUT, e))?;
    let mut reply = String::new();
    io::BufReader::new(stream).read_line(&mut reply).map_err(|e| unanswered(path, within.unwrap_or(REQUEST_TIMEOUT), e))?;
    serde_json::from_str(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("control socket reply {reply:?}: {e}")))
}

/// Connects to a running proxy and asks for its index lines: the stream, once the proxy
/// has said `ok` (waited for no longer than [`REQUEST_TIMEOUT`]), with nothing of the
/// first line after the answer taken. From then on it is read without a timeout: lines
/// come when something happens.
pub fn attach_stream(path: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    let mut stream = connect(path)?;
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    stream.write_all(b"{\"cmd\":\"attach\"}\n").map_err(|e| unanswered(path, REQUEST_TIMEOUT, e))?;
    // The answer, read byte by byte so that nothing of the first line after it is taken.
    let mut answer = Vec::new();
    let mut byte = [0u8];
    loop {
        match io::Read::read(&mut stream, &mut byte).map_err(|e| unanswered(path, REQUEST_TIMEOUT, e))? {
            0 if answer.is_empty() => return Err(io::Error::other("the proxy closed the control socket")),
            1 if byte[0] != b'\n' => answer.push(byte[0]),
            _ => break,
        }
    }
    let first = String::from_utf8_lossy(&answer);
    if !first.contains("\"ok\":true") {
        return Err(io::Error::other(format!("the proxy refused to attach: {first}")));
    }
    stream.set_read_timeout(None)?;
    Ok(stream)
}

/// Attaches to a running proxy and hands `on_line` every index line as it is written,
/// until the proxy stops or `on_line` returns false. Blocking; the proxy's first answer
/// is waited for no longer than [`REQUEST_TIMEOUT`].
pub fn attach(path: &Path, mut on_line: impl FnMut(&str) -> bool) -> io::Result<()> {
    for line in io::BufReader::new(attach_stream(path)?).lines() {
        if !on_line(&line?) {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn me() -> u32 {
        current_uid().expect("this system says which user a process is")
    }

    fn mode_of(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The default socket's directory is one only this user can enter: `$TMPDIR` when it is
    /// that (on macOS it is, per user and 0700) and the path fits a Unix socket's, else the
    /// configuration directory. Never a directory every user can write to.
    #[test]
    fn the_default_socket_is_in_a_directory_only_this_user_can_enter() {
        let tmp = tempfile::tempdir().unwrap();
        let (private, open, config) = (tmp.path().join("private"), tmp.path().join("open"), tmp.path().join("config"));
        for dir in [&private, &open] {
            std::fs::create_dir(dir).unwrap();
        }
        mode_of(&private, 0o700);
        mode_of(&open, 0o1777);
        let name = "geist-9999.sock";
        assert_eq!(control_path_in(9999, Some(&private), &config, Some(me())), private.join(name));
        assert_eq!(control_path_in(9999, Some(&open), &config, Some(me())), config.join(name), "a directory others may enter is not used");
        assert_eq!(control_path_in(9999, None, &config, Some(me())), config.join(name));
        assert_eq!(control_path_in(9999, Some(&tmp.path().join("missing")), &config, Some(me())), config.join(name));
        assert_eq!(control_path_in(9999, Some(&private), &config, Some(me() + 1)), config.join(name), "a directory of another user is not used");
        // A path longer than a Unix socket's can be is not chosen.
        let deep = private.join("d".repeat(100));
        std::fs::create_dir(&deep).unwrap();
        mode_of(&deep, 0o700);
        assert!(deep.join(name).as_os_str().len() > 103);
        assert_eq!(control_path_in(9999, Some(&deep), &config, Some(me())), config.join(name));

        // The real one: under $TMPDIR here (the user's own, 0700 on macOS), short enough.
        let real = default_control_path(9999);
        assert!(real.ends_with(name), "{}", real.display());
        assert!(real.as_os_str().len() <= 103, "{}", real.display());
        assert!(!real.starts_with("/tmp") && !real.starts_with("/private/tmp"), "{}", real.display());
        match std::env::var_os("TMPDIR").map(PathBuf::from) {
            Some(tmpdir) if control_path_in(9999, Some(&tmpdir), &config, Some(me())) != config.join(name) => assert_eq!(real, tmpdir.join(name)),
            tmpdir => {
                eprintln!("$TMPDIR ({tmpdir:?}) is not a directory of this user's alone: the default socket is in the configuration directory");
                assert_eq!(real, crate::ca::default_config_dir().join(name));
            }
        }
    }

    /// The decision, with the users given: a socket file and a peer are both this user's, or
    /// neither is followed.
    #[test]
    fn a_socket_or_a_peer_of_another_user_is_refused() {
        let path = Path::new("/x/c.sock");
        assert!(check_owner(path, 501, Some(501), Some(501)).is_ok());
        for (file, peer) in [(0, Some(501)), (502, Some(502)), (501, Some(502)), (501, Some(0))] {
            let refused = check_owner(path, file, peer, Some(501)).expect_err("another user's socket was taken").to_string();
            assert!(refused.contains("/x/c.sock") && refused.contains("another user"), "{refused}");
        }
    }

    /// The real socket of a real proxy of this user, and the real `getpeereid`: followed. The
    /// same socket as somebody else (the user injected): neither followed nor replaced.
    #[tokio::test]
    async fn a_socket_of_another_user_is_neither_followed_nor_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("c.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let stream = connect(&path).expect("this user's own socket is followed");
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(peer_uid(&stream).unwrap(), Some(me()), "getpeereid names this user");
        assert_eq!(peer_uid(&accepted).unwrap(), Some(me()));

        let refused = connect_as(&path, Some(me() + 1)).expect_err("a socket of another user was followed").to_string();
        assert!(refused.contains("another user"), "{refused}");
        drop(listener);
        // Nobody answers there any more: a stale socket of this user's would be replaced; of
        // another's, it is left alone.
        let refused = bind_as(&path, Some(me() + 1)).expect_err("another user's socket was replaced").to_string();
        assert!(refused.contains("another user"), "{refused}");
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_socket(), "and it is still there");
        bind_as(&path, Some(me())).expect("this user's stale socket is replaced");
    }

    /// A proxy that is suspended (ctrl-Z, a debugger): its socket is bound, nobody accepts.
    /// Whoever asks it gets an error after the timeout, not a wait without end.
    #[test]
    fn a_proxy_that_is_bound_and_says_nothing_is_an_error_after_the_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("hung.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        for attach_too in [false, true] {
            let (tx, rx) = std::sync::mpsc::channel();
            let asked = path.clone();
            let began = Instant::now();
            // On a thread of its own: a request that never returns must fail the test, not hang it.
            std::thread::spawn(move || {
                let got = if attach_too { attach(&asked, |_| true).map(|()| Value::Null) } else { request(&asked, "status") };
                let _ = tx.send(got.map_err(|e| (e.kind(), e.to_string())));
            });
            let got = rx.recv_timeout(Duration::from_secs(10)).expect("the request never returned: it waits for the answer without a timeout");
            let (kind, said) = got.expect_err("nobody answered, and it says somebody did");
            assert_eq!(kind, io::ErrorKind::TimedOut, "{said}");
            assert!(said.contains("did not answer within 3 s") && said.contains("hung.sock"), "{said}");
            assert!(began.elapsed() >= Duration::from_secs(2), "it gave up after {:?}", began.elapsed());
        }
    }
}
