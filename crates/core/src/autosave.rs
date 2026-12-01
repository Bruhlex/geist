//! Auto-save limits: how many of its old sessions the proxy keeps, and how much room they
//! may take (`run --auto-save-keep N`, `--auto-save-max-gb G`).
//!
//! **Only what the proxy made is ever removed.** A session the proxy starts in its own
//! sessions directory ([`crate::session::new_session_dir`], no `--session` given) gets a
//! small file when it is made, [`MARKER`]:
//! `{"version":1,"started":"2026-12-01T10:00:00.000+01:00","pid":4242}`. The limits look in
//! that one directory, at the directories directly in it that carry such a file (as a
//! regular file, the directory itself not a link), and at nothing else: a directory given
//! with `--session`, wherever it is, has no marker and is never removed; nor is anything
//! outside the sessions directory, a session made before markers were, or a file.
//!
//! **Never what is in use.** The running session is never removed, and neither is one that
//! another proxy records into: a running proxy holds an exclusive lock on its marker for as
//! long as it runs, and a marker that cannot be locked is left alone, with its directory.
//!
//! **Oldest first.** The sessions are taken in the order they were started (the marker's
//! `started`; the marker file's time when that cannot be read), and the oldest are removed
//! until there are no more than `keep` (the running one counted among them) and they take
//! no more than `max_bytes` together. The size of a session is the sum of the sizes of its
//! files, counted from the files themselves (links are not followed). What is in use counts
//! and stays; when that alone is over a limit, everything else goes and the limit is left
//! exceeded. Sessions are sized only for a limit on size (one on their number sizes only
//! those it removes, for what is said of them), and a session that has ended is sized once
//! while the proxy runs: it does not change.
//!
//! The limits are applied when the proxy starts — beside its listeners, which serve from
//! the first moment — and then every [`EVERY`] while it runs, not on every write. Each
//! removal is one line in the running session's index,
//! `{"kind":"auto-save","t":"…","removed":"2026-11-30T09-12-44-4242","bytes":N,"started":"…"}`
//! (with `"at_start":true` for the pass at the start, which `run` prints with its other
//! start lines), and `run` prints it.
//!
//! **A marker is never seen unlocked.** It is written and locked under a temporary name
//! (`auto-save.json.tmp`, which nothing reads) and only then given its name; the limits
//! lock a session's marker themselves before they remove it, and keep it locked while they
//! do, so a session another proxy has begun to use is never taken for one nobody uses.
//! (The lock is `flock`: it holds between processes of one machine. On a sessions directory
//! that several machines share, a lock taken on one is not seen on another.)

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;


use serde_json::json;
use time::OffsetDateTime;

use crate::listener::Shared;
use crate::session::Session;

/// The file that marks a session directory as one the proxy made in its own sessions
/// directory. Only directories that carry it are ever removed.
pub const MARKER: &str = "auto-save.json";

/// How often the limits are applied while the proxy runs, beside once at its start.
pub const EVERY: Duration = Duration::from_secs(60);

/// How far down a session's directories are walked to count its size. A session is three
/// deep (`raw/conn/…`); anything deeper is not the proxy's and is not counted.
const MAX_DEPTH: usize = 8;

/// Where the proxy keeps its sessions, whether this run's is one of them, and the limits.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoSave {
    /// The proxy's sessions directory ([`crate::session::default_sessions_dir`]): where it
    /// makes sessions, and the only place it removes any.
    pub dir: PathBuf,
    /// This run's session was made by the proxy in `dir` (no `--session` was given): it is
    /// marked as the proxy's own, and later runs may remove it. Its directory must then be
    /// directly in `dir`.
    pub own: bool,
    /// Keep at most this many sessions (the running one among them).
    pub keep: Option<usize>,
    /// Keep at most this many bytes of sessions (the running one among them).
    pub max_bytes: Option<u64>,
    /// How often the limits are applied while the proxy runs.
    pub every: Duration,
}

impl Default for AutoSave {
    fn default() -> Self {
        AutoSave { dir: PathBuf::new(), own: false, keep: None, max_bytes: None, every: EVERY }
    }
}

impl AutoSave {
    /// Whether any limit is set: without one nothing is ever removed.
    pub fn limited(&self) -> bool {
        self.keep.is_some() || self.max_bytes.is_some()
    }

    /// The limits in words: `keep 10 sessions, at most 20 GB`.
    pub fn said(&self) -> String {
        let mut parts = Vec::new();
        if let Some(keep) = self.keep {
            parts.push(format!("keep {keep} session{}", if keep == 1 { "" } else { "s" }));
        }
        if let Some(max) = self.max_bytes {
            parts.push(format!("at most {}", size_said(max)));
        }
        parts.join(", ")
    }
}

/// A size as a person reads it: `512 B`, `3.4 MB`, `20 GB` (powers of 1000, as `--auto-save-max-gb`).
pub fn size_said(bytes: u64) -> String {
    let units = [("GB", 1e9), ("MB", 1e6), ("kB", 1e3)];
    for (unit, size) in units {
        if bytes as f64 >= size {
            let value = bytes as f64 / size;
            return if value >= 100.0 || value.fract() == 0.0 { format!("{value:.0} {unit}") } else { format!("{value:.1} {unit}") };
        }
    }
    format!("{bytes} B")
}

/// A session the limits removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    pub dir: PathBuf,
    /// What its files took.
    pub bytes: u64,
    /// When it was started, as its marker says.
    pub started: String,
}

impl Removed {
    /// Its line in the running session's index.
    pub fn index_line(&self, t: &str) -> serde_json::Value {
        json!({
            "kind": "auto-save",
            "t": t,
            "removed": self.dir.file_name().map(|name| name.to_string_lossy().into_owned()),
            "bytes": self.bytes,
            "started": self.started,
        })
    }
}

/// What the limits have removed while a proxy runs, for `status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    pub removed: u64,
    pub bytes: u64,
    /// Why the limits could not be applied the last time, when they could not.
    pub error: Option<String>,
}

impl Tally {
    fn add(&mut self, removed: &[Removed]) {
        self.removed += removed.len() as u64;
        self.bytes += removed.iter().map(|r| r.bytes).sum::<u64>();
    }
}

/// The limits applied once, on a thread for blocking work: what was removed is written to
/// the running session's index, a line each (`at_start` for the pass at the start), and
/// returned; why nothing could be, in one line (`"error"`) and in `tally`. `sizes` is what
/// is known of the sessions' sizes, kept from one pass to the next.
async fn apply_once(session: &Arc<Session>, auto_save: &AutoSave, tally: &Mutex<Tally>, sizes: &mut Sizes, at_start: bool) -> Vec<Removed> {
    let (dir, running, keep, max_bytes) = (auto_save.dir.clone(), session.dir().to_path_buf(), auto_save.keep, auto_save.max_bytes);
    let mut known = std::mem::take(sizes);
    let done = tokio::task::spawn_blocking(move || {
        let pruned = prune_with(&dir, Some(&running), keep, max_bytes, &mut known);
        (pruned, known)
    })
    .await;
    let t = crate::render::index_time(session.now());
    let done = done.map_err(io::Error::other).and_then(|(found, known)| {
        *sizes = known;
        found
    });
    match done {
        Ok(Pruned { removed, failed }) => {
            for gone in &removed {
                let mut line = gone.index_line(&t);
                if at_start {
                    line["at_start"] = true.into();
                }
                let _ = session.append(&line, false);
            }
            let error = (!failed.is_empty()).then(|| {
                failed.iter().map(|(dir, why)| format!("{} could not be removed: {why}", dir.display())).collect::<Vec<_>>().join("; ")
            });
            if let Some(error) = &error {
                let _ = session.append(&json!({"kind": "auto-save", "t": t, "error": error}), false);
            }
            let mut tally = tally.lock().unwrap_or_else(|e| e.into_inner());
            tally.add(&removed);
            tally.error = error;
            removed
        }
        Err(e) => {
            let error = format!("{}: {e}", auto_save.dir.display());
            let _ = session.append(&json!({"kind": "auto-save", "t": t, "error": error}), false);
            tally.lock().unwrap_or_else(|e| e.into_inner()).error = Some(error);
            Vec::new()
        }
    }
}

/// The limits applied when the proxy starts, once its listeners serve — what that pass
/// removed is told to `shared.auto_save_start` — and then every [`AutoSave::every`] while it
/// runs, among its tasks (a stop ends it).
pub(crate) fn spawn(shared: &Arc<Shared>) {
    let weak = Arc::downgrade(shared);
    let every = shared.auto_save.every;
    shared.tasks.spawn(async move {
        let mut sizes = Sizes::default();
        let mut at_start = true;
        loop {
            let Some(shared) = weak.upgrade() else { return };
            #[cfg(test)]
            if let Some(hold) = tests::held(&shared.auto_save.dir).filter(|_| at_start) {
                let _ = hold.acquire().await;
            }
            let removed = apply_once(&shared.session, &shared.auto_save, &shared.auto_saved, &mut sizes, at_start).await;
            if at_start {
                shared.auto_save_start.send_replace(Some(removed));
                at_start = false;
            }
            drop(shared);
            tokio::time::sleep(every).await;
        }
    });
}

/// How the limits stand, for `status`: `null` without limits.
pub(crate) fn status(shared: &Shared) -> serde_json::Value {
    if !shared.auto_save.limited() {
        return serde_json::Value::Null;
    }
    let tally = shared.auto_saved.lock().unwrap_or_else(|e| e.into_inner()).clone();
    json!({
        "dir": shared.auto_save.dir.to_string_lossy(),
        "keep": shared.auto_save.keep,
        "max_bytes": shared.auto_save.max_bytes,
        "own": shared.auto_save.own,
        // This run's session is one of the proxy's own, held as in use.
        "marked": shared.auto_save_marker.is_some(),
        "removed": tally.removed,
        "removed_bytes": tally.bytes,
        "error": tally.error,
    })
}

/// Marks `session_dir` as a session the proxy made in its own sessions directory, started
/// at `started` (RFC 3339). Returns the marker, open and locked: a session whose marker is
/// locked is in use, and is not removed. The lock goes with the file.
///
/// The marker is made, locked and written under a temporary name first, and given its own
/// name only then (a second name for the same file, the temporary one then let go of): it
/// is never there to be seen unlocked, or half written. A marker that is there already is
/// an error, as it was made anew.
pub fn mark(session_dir: &Path, started: &str) -> io::Result<File> {
    let path = session_dir.join(MARKER);
    let tmp = session_dir.join(format!("{MARKER}.tmp"));
    let said = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&tmp).map_err(said)?;
    let locked = (|| {
        // Nobody else knows the temporary name; should anything hold it all the same, it is
        // waited for a moment.
        let mut tries = 0;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) if tries < 50 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(io::Error::other(e.to_string())),
            }
        }
        let mut text = serde_json::to_vec(&json!({"version": 1, "started": started, "pid": std::process::id()})).map_err(crate::session::json_error)?;
        text.push(b'\n');
        file.write_all(&text)?;
        // Its own name, only if it has none yet: the lock is the file's, whatever its name.
        fs::hard_link(&tmp, &path)
    })();
    let _ = fs::remove_file(&tmp);
    locked.map_err(said)?;
    Ok(file)
}

/// What one application of the limits did.
#[derive(Debug, Default)]
pub struct Pruned {
    /// The sessions removed, the oldest first.
    pub removed: Vec<Removed>,
    /// Sessions that were to go and could not be removed (whole: their marker stays until
    /// the rest is gone, so that they are tried again), with why.
    pub failed: Vec<(PathBuf, String)>,
}

/// What is known of the sizes of sessions that have ended, kept from one application of
/// the limits to the next: a session that nobody records into does not change. By the
/// directory, which must still be the same one (device and inode).
#[derive(Debug, Default)]
pub struct Sizes {
    known: std::collections::HashMap<PathBuf, (u64, u64, u64)>,
}

impl Sizes {
    /// The size of the session in `dir`: counted when it is in use (it grows), or not
    /// known yet; else as it was counted before.
    fn of(&mut self, dir: &Path, in_use: bool) -> u64 {
        use std::os::unix::fs::MetadataExt as _;
        let id = fs::symlink_metadata(dir).map(|meta| (meta.dev(), meta.ino())).ok();
        if !in_use
            && let (Some((dev, ino)), Some((known_dev, known_ino, bytes))) = (id, self.known.get(dir))
            && (dev, ino) == (*known_dev, *known_ino)
        {
            return *bytes;
        }
        let bytes = size(dir, 0);
        match id {
            Some((dev, ino)) if !in_use => {
                self.known.insert(dir.to_path_buf(), (dev, ino, bytes));
            }
            _ => {
                self.known.remove(dir);
            }
        }
        bytes
    }
}

/// Applies the limits to the sessions in `sessions_dir`. `running` is this run's session,
/// which is never removed (wherever it is). An error only when the directory cannot be read.
pub fn prune(sessions_dir: &Path, running: Option<&Path>, keep: Option<usize>, max_bytes: Option<u64>) -> io::Result<Pruned> {
    prune_with(sessions_dir, running, keep, max_bytes, &mut Sizes::default())
}

/// [`prune`], with what is known of the sessions' sizes from an earlier application.
pub fn prune_with(sessions_dir: &Path, running: Option<&Path>, keep: Option<usize>, max_bytes: Option<u64>, sizes: &mut Sizes) -> io::Result<Pruned> {
    let mut pruned = Pruned::default();
    if keep.is_none() && max_bytes.is_none() {
        return Ok(pruned);
    }
    let running = running.and_then(|dir| fs::canonicalize(dir).ok());
    let is_running = |dir: &Path| running.as_deref().is_some_and(|running| fs::canonicalize(dir).is_ok_and(|dir| dir == running));
    let mut found: Vec<Found> = Vec::new();
    for entry in fs::read_dir(sessions_dir)? {
        let Ok(entry) = entry else { continue };
        // The directory itself, not a link to one somewhere else.
        let dir = entry.path();
        if !fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let Some((started, sort)) = marked(&dir) else { continue };
        let protected = is_running(&dir) || in_use(&dir);
        // Sized only for a limit on size.
        let bytes = max_bytes.map(|_| sizes.of(&dir, protected));
        found.push(Found { bytes, dir, started, sort, protected });
    }
    // What is known of directories that are gone is let go of.
    sizes.known.retain(|dir, _| found.iter().any(|f| f.dir == *dir));
    // The oldest first; two started at the same moment by their names.
    found.sort_by(|a, b| a.sort.cmp(&b.sort).then_with(|| a.dir.cmp(&b.dir)));
    let (mut count, mut total) = (found.len(), found.iter().filter_map(|f| f.bytes).sum::<u64>());
    let over = |count: usize, total: u64| keep.is_some_and(|keep| count > keep) || max_bytes.is_some_and(|max| total > max);
    for session in found {
        if !over(count, total) {
            break;
        }
        if session.protected {
            continue;
        }
        // Looked at once more just before, and held: still a directory with its marker,
        // still not this run's, and its marker locked by the limits themselves while the
        // session goes, so that nobody can have begun to use it meanwhile.
        if marked(&session.dir).is_none() || !fs::symlink_metadata(&session.dir).is_ok_and(|meta| meta.is_dir()) || is_running(&session.dir) {
            continue;
        }
        let Some(_held) = hold(&session.dir) else { continue };
        let bytes = session.bytes.unwrap_or_else(|| sizes.of(&session.dir, false));
        if let Err(e) = remove(&session.dir) {
            pruned.failed.push((session.dir, e.to_string()));
            continue;
        }
        sizes.known.remove(&session.dir);
        count -= 1;
        total -= session.bytes.unwrap_or(0);
        pruned.removed.push(Removed { dir: session.dir, bytes, started: session.started });
    }
    Ok(pruned)
}

/// Removes a session's directory with everything in it, its marker last: a session that
/// could not be removed whole still says it is the proxy's, and is tried again.
fn remove(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == MARKER {
            continue;
        }
        // Not followed when it is a link: the link goes, not what it points to.
        if entry.file_type()?.is_dir() { fs::remove_dir_all(entry.path())? } else { fs::remove_file(entry.path())? }
    }
    fs::remove_file(dir.join(MARKER))?;
    fs::remove_dir(dir)
}

/// A session of the proxy's own, as the limits see it.
struct Found {
    dir: PathBuf,
    /// Its size, when there is a limit on size.
    bytes: Option<u64>,
    started: String,
    /// When it was started, as a number that sorts.
    sort: i128,
    /// The running session, or one in use by another proxy.
    protected: bool,
}

/// When the session in `dir` was started, as its marker says and as a number that sorts;
/// `None` when it has no marker (a regular file) and is therefore not the proxy's.
fn marked(dir: &Path) -> Option<(String, i128)> {
    let path = dir.join(MARKER);
    let meta = fs::symlink_metadata(&path).ok().filter(|meta| meta.is_file())?;
    let mut text = Vec::new();
    // A marker is a line; more is not read.
    let _ = File::open(&path).ok()?.take(4096).read_to_end(&mut text);
    let said = serde_json::from_slice::<serde_json::Value>(&text).ok().and_then(|marker| marker["started"].as_str().map(str::to_string));
    let parsed = said.as_deref().and_then(|started| OffsetDateTime::parse(started, &time::format_description::well_known::Rfc3339).ok());
    match (said, parsed) {
        (Some(started), Some(at)) => Some((started, at.unix_timestamp_nanos())),
        // A marker that does not say when: the file's own time.
        _ => {
            let at = OffsetDateTime::from(meta.modified().ok()?);
            Some((crate::render::index_time(at), at.unix_timestamp_nanos()))
        }
    }
}

/// Whether another proxy records into the session in `dir`: it holds its marker locked.
fn in_use(dir: &Path) -> bool {
    match File::open(dir.join(MARKER)) {
        Ok(file) => matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)),
        Err(_) => false,
    }
}

/// The marker of the session in `dir`, locked by the limits themselves; `None` when it is
/// in use (or gone).
fn hold(dir: &Path) -> Option<File> {
    let file = File::open(dir.join(MARKER)).ok()?;
    file.try_lock().ok()?;
    Some(file)
}

/// The sizes of the files under `dir`, links not followed, [`MAX_DEPTH`] deep at most.
fn size(dir: &Path, depth: usize) -> u64 {
    #[cfg(test)]
    if depth == 0 {
        tests::SIZED.with(|sized| sized.set(sized.get() + 1));
    }
    let Ok(entries) = fs::read_dir(dir) else { return 0 };
    let mut total = 0;
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_file() {
            total += entry.metadata().map_or(0, |meta| meta.len());
        } else if kind.is_dir() && depth < MAX_DEPTH {
            total += size(&entry.path(), depth + 1);
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// How many sessions were sized on this thread.
        pub(super) static SIZED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Start passes that wait, by sessions directory, until they are let go.
    static HOLD: Mutex<Vec<(PathBuf, Arc<tokio::sync::Semaphore>)>> = Mutex::new(Vec::new());

    pub(super) fn held(dir: &Path) -> Option<Arc<tokio::sync::Semaphore>> {
        HOLD.lock().unwrap().iter().find(|(held, _)| held == dir).map(|(_, hold)| hold.clone())
    }

    fn sized() -> usize {
        SIZED.with(|sized| sized.replace(0))
    }

    /// Sessions are sized only for a limit on size: a limit on their number removes the
    /// oldest without looking into the others (the ones it removes are sized, for what is
    /// said of them).
    #[test]
    fn sessions_are_sized_only_for_a_limit_on_size() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        for (name, minutes) in [("a", 1), ("b", 2), ("c", 3)] {
            session(&sessions, name, minutes, 1000, false);
        }
        let (running, _lock) = session(&sessions, "running", 4, 1000, true);
        sized();
        assert!(prune(&sessions, Some(&running), Some(10), None).unwrap().removed.is_empty());
        assert_eq!(sized(), 0, "sessions were sized for a limit on their number");
        let removed = prune(&sessions, Some(&running), Some(2), None).unwrap().removed;
        assert_eq!(removed_names(&removed), ["a", "b"]);
        assert_eq!(removed[0].bytes, size_of_removed(1000));
        sized();
        assert_eq!(names(&sessions), ["c", "running"]);

        // For a limit on size every session is sized; the next time only what may have
        // grown since: the running session, and one another proxy records into.
        let (_other, _other_lock) = session(&sessions, "another", 5, 1000, true);
        let mut sizes = Sizes::default();
        assert!(prune_with(&sessions, Some(&running), None, Some(u64::MAX), &mut sizes).unwrap().removed.is_empty());
        assert_eq!(sized(), 3);
        assert!(prune_with(&sessions, Some(&running), None, Some(u64::MAX), &mut sizes).unwrap().removed.is_empty());
        assert_eq!(sized(), 2, "an ended session was sized again");
        // And what is known of it is right: it goes when the limit says so.
        let removed = prune_with(&sessions, Some(&running), None, Some(dir_size(&running) + dir_size(&sessions.join("another"))), &mut sizes).unwrap().removed;
        assert_eq!(removed_names(&removed), ["c"]);
        assert_eq!(removed[0].bytes, size_of_removed(1000));
    }

    /// The pass made when the proxy starts does not hold up its listeners: the proxy serves
    /// while it runs, and what it removed is had once it is done.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_start_pass_does_not_hold_up_the_listeners() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        session(&sessions, "a", 1, 10, false);
        session(&sessions, "b", 2, 10, false);
        let hold = Arc::new(tokio::sync::Semaphore::new(0));
        HOLD.lock().unwrap().push((sessions.clone(), hold.clone()));
        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site_addr = site.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = site.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = tcp.read(&mut buf).await;
                    let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                });
            }
        });
        let mut cfg = crate::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            socks: None,
            ca_dir: tmp.path().join("ca"),
            session_dir: sessions.join("running"),
            upstream: crate::UpstreamConfig { connect_timeout: Duration::from_secs(5), ..crate::UpstreamConfig::default() },
            passthrough: Vec::new(),
            focus: Vec::new(),
            probe: crate::Probe::Rustls,
            control: crate::Control::Off,
            limits: crate::Limits::default(),
            local_targets: crate::LocalTargets::default(),
            api: None,
            bridge: None,
            rules: None,
            breakpoint_timeout: None,
            wireguard: None,
            quic: crate::QuicConfig::default(),
            auto_save: AutoSave { dir: sessions.clone(), own: true, keep: Some(1), ..AutoSave::default() },
            mirror: None,
            reverse: Vec::new(),
            forward: Vec::new(),
            allow: Vec::new(),
        };
        cfg.local_targets = crate::LocalTargets::Always;
        let running = tokio::time::timeout(Duration::from_secs(5), crate::Proxy::start(cfg)).await.expect("the proxy did not start while its start-up pass was held").unwrap();
        let mut tcp = tokio::net::TcpStream::connect(running.http_addr()).await.unwrap();
        tcp.write_all(format!("GET http://{site_addr}/ HTTP/1.1\r\nHost: {site_addr}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut answer)).await.expect("the proxy did not serve while its start-up pass was held").unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
        assert_eq!(names(&sessions), ["a", "b", "running"]);
        // Let go, the pass removes what it is to, and says so.
        hold.add_permits(1);
        let removed = tokio::time::timeout(Duration::from_secs(5), running.removed_at_start()).await.expect("the start-up pass never ended");
        assert_eq!(removed_names(&removed), ["a", "b"]);
        assert_eq!(names(&sessions), ["running"]);
        running.stop().await;
    }

    /// A session as the proxy makes it in `sessions`: a directory with its marker (started
    /// `minutes` after a fixed time) and one file of `bytes` bytes. Returns its directory
    /// and its marker, still locked when `in_use`.
    fn session(sessions: &Path, name: &str, minutes: i64, bytes: usize, in_use: bool) -> (PathBuf, Option<File>) {
        let dir = sessions.join(name);
        fs::create_dir_all(dir.join("raw")).unwrap();
        fs::write(dir.join("raw/000001.res"), vec![b'x'; bytes]).unwrap();
        let started = (time::macros::datetime!(2026-11-30 10:00:00 UTC) + time::Duration::minutes(minutes)).format(&time::format_description::well_known::Rfc3339).unwrap();
        let marker = mark(&dir, &started).unwrap();
        (dir, in_use.then_some(marker))
    }

    fn names(sessions: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(sessions).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    fn removed_names(removed: &[Removed]) -> Vec<String> {
        removed.iter().map(|r| r.dir.file_name().unwrap().to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn old_sessions_beyond_the_limit_are_removed_oldest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        // Named so that their names sort otherwise than their start: the start decides.
        for (name, minutes) in [("e", 1), ("d", 2), ("c", 3), ("b", 4)] {
            session(&sessions, name, minutes, 1000, false);
        }
        let (running, _lock) = session(&sessions, "a", 5, 1000, true);
        // What is in the directory beside sessions is not looked at.
        fs::write(sessions.join("notes.txt"), b"mine").unwrap();
        std::os::unix::fs::symlink(&running, sessions.join("link")).unwrap();

        let removed = prune(&sessions, Some(&running), Some(3), None).unwrap().removed;
        assert_eq!(removed_names(&removed), ["e", "d"], "the two oldest, oldest first");
        assert!(removed.iter().all(|r| r.bytes > 1000 && r.started.starts_with("2026-11-30T10:0")), "{removed:?}");
        assert_eq!(names(&sessions), ["a", "b", "c", "link", "notes.txt"]);
        // Within the limit now: nothing more goes.
        assert!(prune(&sessions, Some(&running), Some(3), None).unwrap().removed.is_empty());

        // By size: the oldest go first, even a small one before a large newer one.
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        session(&sessions, "old-small", 1, 1000, false);
        session(&sessions, "newer-large", 2, 10_000, false);
        let (running, _lock) = session(&sessions, "running", 3, 1000, true);
        let size = |name: &str| dir_size(&sessions.join(name));
        let all = size("old-small") + size("newer-large") + size("running");
        let removed = prune(&sessions, Some(&running), None, Some(all - 1)).unwrap().removed;
        assert_eq!(removed_names(&removed), ["old-small"]);
        assert_eq!(removed[0].bytes, size_of_removed(1000));
        assert_eq!(names(&sessions), ["newer-large", "running"]);
        // Both limits: whichever is exceeded removes.
        let removed = prune(&sessions, Some(&running), Some(5), Some(size("running"))).unwrap().removed;
        assert_eq!(removed_names(&removed), ["newer-large"]);
        assert_eq!(names(&sessions), ["running"]);
    }

    /// The size of a session of [`session`] with a file of `bytes`: the file and the marker.
    fn size_of_removed(bytes: u64) -> u64 {
        let tmp = tempfile::tempdir().unwrap();
        session(tmp.path(), "s", 0, bytes as usize, false);
        dir_size(&tmp.path().join("s"))
    }

    fn dir_size(dir: &Path) -> u64 {
        let mut total = 0;
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                total += dir_size(&entry.path());
            } else if kind.is_file() {
                total += entry.metadata().unwrap().len();
            }
        }
        total
    }

    #[test]
    fn a_session_given_by_path_is_never_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        // What `--session` makes: a session without a marker, here even in the sessions
        // directory itself, and the oldest of all by its files' times.
        let given = sessions.join("given");
        drop(crate::session::Session::create(&given).unwrap());
        fs::write(given.join("raw/000001.res"), vec![b'x'; 50_000]).unwrap();
        // A marker that is not a file is no marker.
        let fake = sessions.join("fake");
        fs::create_dir_all(fake.join(MARKER)).unwrap();
        // A marked session outside the sessions directory is not looked at.
        let elsewhere = tmp.path().join("elsewhere");
        session(&elsewhere, "far", 0, 10, false);
        session(&sessions, "old", 1, 10, false);
        let (running, _lock) = session(&sessions, "running", 2, 10, true);

        let removed = prune(&sessions, Some(&running), Some(1), Some(1)).unwrap().removed;
        assert_eq!(removed_names(&removed), ["old"]);
        assert_eq!(names(&sessions), ["fake", "given", "running"]);
        assert!(given.join("raw/000001.res").is_file() && given.join("index.jsonl").is_file());
        assert!(elsewhere.join("far").join(MARKER).is_file());
    }

    #[test]
    fn the_running_session_is_never_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        session(&sessions, "older", 1, 10, false);
        // Another proxy records into this one: its marker is locked.
        let (_other, _other_lock) = session(&sessions, "another-proxy", 2, 10, true);
        // The running session is the oldest here, and is not even locked: it is named.
        let (running, _) = session(&sessions, "running", 0, 10_000, false);

        let removed = prune(&sessions, Some(&running), Some(1), Some(1)).unwrap().removed;
        assert_eq!(removed_names(&removed), ["older"]);
        assert_eq!(names(&sessions), ["another-proxy", "running"]);
        // Its lock let go of, the other proxy's session is an old session like any other.
        drop(_other_lock);
        let removed = prune(&sessions, Some(&running), Some(1), None).unwrap().removed;
        assert_eq!(removed_names(&removed), ["another-proxy"]);
        assert_eq!(names(&sessions), ["running"]);
        // A running session in another directory is not counted here: everything goes.
        session(&sessions, "x", 3, 10, false);
        let removed = prune(&sessions, Some(&tmp.path().join("given-by-path")), Some(1), None).unwrap().removed;
        assert_eq!(removed_names(&removed), ["running"]);
        assert_eq!(names(&sessions), ["x"]);
    }

    /// A session that is being marked is never taken for one that is not in use: a proxy
    /// that applies the limits beside one that is starting (here: over and over, keeping
    /// none) neither removes the new session nor makes its marking fail.
    #[test]
    fn a_session_being_marked_is_never_taken_for_one_not_in_use() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let pruners: Vec<_> = (0..2)
            .map(|_| {
                let (sessions, stop) = (sessions.clone(), stop.clone());
                std::thread::spawn(move || {
                    let mut removed = Vec::new();
                    while !stop.load(Ordering::SeqCst) {
                        if let Ok(pruned) = prune(&sessions, None, Some(0), None) {
                            removed.extend(removed_names(&pruned.removed));
                        }
                    }
                    removed
                })
            })
            .collect();
        let (mut wrong, mut held) = (Vec::new(), Vec::new());
        for n in 0..1000 {
            let dir = sessions.join(format!("s{n:03}"));
            fs::create_dir_all(dir.join("raw")).unwrap();
            match mark(&dir, "2026-12-01T10:00:00.000+01:00") {
                Ok(lock) => {
                    if !dir.join(MARKER).is_file() {
                        wrong.push(format!("{n}: removed while it was being marked"));
                    }
                    held.push(lock);
                }
                Err(e) => wrong.push(format!("{n}: not marked: {e}")),
            }
        }
        stop.store(true, Ordering::SeqCst);
        let removed: Vec<String> = pruners.into_iter().flat_map(|pruner| pruner.join().unwrap()).collect();
        assert!(wrong.is_empty() && removed.is_empty(), "{} wrong: {:#?}\nremoved: {removed:?}", wrong.len(), &wrong[..wrong.len().min(5)]);
        // Each marker is whole, and no temporary file is left beside it.
        let marker: serde_json::Value = serde_json::from_slice(&fs::read(sessions.join("s000").join(MARKER)).unwrap()).unwrap();
        assert_eq!(marker["started"], "2026-12-01T10:00:00.000+01:00");
        assert!(fs::read_dir(sessions.join("s000")).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
    }

    #[test]
    fn sizes_are_said_as_people_read_them() {
        assert_eq!(size_said(512), "512 B");
        assert_eq!(size_said(1500), "1.5 kB");
        assert_eq!(size_said(3_400_000), "3.4 MB");
        assert_eq!(size_said(20_000_000_000), "20 GB");
        assert_eq!(AutoSave { keep: Some(10), max_bytes: Some(20_000_000_000), ..AutoSave::default() }.said(), "keep 10 sessions, at most 20 GB");
    }
}
