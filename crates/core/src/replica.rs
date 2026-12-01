//! Mirroring a session (`run --mirror DIR`): every file written into the session directory
//! is also written into `DIR/<session name>`, under the same relative path — a shared
//! folder, a second disk.
//!
//! **Recording never waits for the mirror.** What writes into the session says which file
//! it wrote ([`crate::session::Session`] hands it on); that name goes into a bounded set,
//! at once and without waiting, and a thread of the mirror's own copies what the set names:
//! a file that is appended to (the index, a body, an event log, WebSocket frames) from where
//! the mirror's copy ends, any other whole, to a temporary name and then renamed. A name
//! that is named again before it was copied is copied once. When the set is full the names
//! that do not fit are not kept: the mirror then compares the whole directory with its copy
//! the next time round ("a sweep"), and copies what differs. Files the proxy does not write
//! itself — `marks.json`, which the window and the command line change beside a running
//! proxy — are found by a sweep of the session's top level every two seconds.
//!
//! **A mirror that fails costs the recording nothing.** A copy that fails (the share went
//! away, the disk is full) is said once in the session's index,
//! `{"kind":"mirror","t":"…","ok":false,"to":"…","error":"…"}`; nothing is copied for the
//! retry interval ([`RETRY`]), and what was named meanwhile is not kept; then the mirror
//! tries again, with a sweep, and when that works the index says so,
//! `{"kind":"mirror","t":"…","ok":true,"to":"…"}`. At most one attempt per interval.
//!
//! When the proxy stops, the mirror makes one last sweep (given [`FINISH_WITHIN`] at most),
//! so that the copy is whole. The copy has the session's permissions: directories 0700,
//! files 0600. The mirror directory may not be inside the session, nor the session inside
//! the mirror's copy of it (or the same directory): refused at start.

use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::session::Session;

/// How long the mirror waits after a failure before it tries again.
pub const RETRY: Duration = Duration::from_secs(30);
/// How long a stopping proxy gives the mirror's last sweep.
pub const FINISH_WITHIN: Duration = Duration::from_secs(10);
/// How many names wait to be copied at most; what does not fit is found by a sweep.
const MAX_PENDING: usize = 4096;
/// How often the session's top level is looked over for files the proxy does not write.
const TOP_EVERY: Duration = Duration::from_secs(2);
/// How deep a sweep goes: a session is three deep (`raw/conn/…`).
const MAX_DEPTH: usize = 8;

/// `--mirror DIR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirror {
    /// Where copies of sessions go: this run's is `dir/<session name>`.
    pub dir: PathBuf,
    /// How long after a failure the next attempt is made ([`RETRY`]).
    pub retry: Duration,
}

impl Mirror {
    pub fn to(dir: PathBuf) -> Mirror {
        Mirror { dir, retry: RETRY }
    }

    /// Where the copy of the session in `session_dir` goes.
    pub fn target(&self, session_dir: &Path) -> PathBuf {
        self.dir.join(session_dir.file_name().unwrap_or(session_dir.as_os_str()))
    }
}

/// `path` as the file system has it: absolute, with every link of the part that exists
/// followed, and the part that does not exist yet after it.
fn resolved(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(path) };
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    loop {
        if let Ok(mut real) = fs::canonicalize(existing) {
            for part in rest.iter().rev() {
                real.push(part);
            }
            return real;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                existing = parent;
            }
            _ => return absolute,
        }
    }
}

/// Refuses a mirror that would copy the session into itself, or over itself: its directory
/// inside the session, the session inside the copy, or the two the same. Paths are compared
/// as the file system has them (links followed, as far as the paths exist).
pub fn check(session_dir: &Path, mirror: &Mirror) -> Result<(), String> {
    let session = resolved(session_dir);
    let (dir, target) = (resolved(&mirror.dir), resolved(&mirror.target(session_dir)));
    if target == session {
        return Err(format!("the copy of the session would be the session itself ({})", session.display()));
    }
    if dir.starts_with(&session) || target.starts_with(&session) {
        return Err(format!("it is inside the session ({}), which would then copy itself", session.display()));
    }
    if session.starts_with(&target) {
        return Err(format!("the session ({}) is inside its own copy ({})", session.display(), target.display()));
    }
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What waits to be copied.
#[derive(Default)]
struct Queue {
    names: HashSet<String>,
    /// Names were left out: the next round is a sweep.
    overflow: bool,
    /// The proxy is stopping: one last sweep, then the end.
    stop: bool,
    /// The end at once, without a last sweep.
    abandon: bool,
}

/// How the mirror stands, for `status`.
#[derive(Clone)]
struct State {
    ok: bool,
    error: Option<String>,
    copied: u64,
}

struct Inner {
    queue: Mutex<Queue>,
    wake: Condvar,
    state: Mutex<State>,
}

/// The mirror of a running session.
pub(crate) struct Replica {
    to: PathBuf,
    inner: Arc<Inner>,
    /// Told when the mirror's thread has ended.
    done: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl Replica {
    /// Where the copy is.
    pub fn to(&self) -> &Path {
        &self.to
    }

    /// The file `name` (relative to the session) was written: it is to be copied. Never
    /// waits for the copying.
    pub fn changed(&self, name: &str) {
        let mut queue = lock(&self.inner.queue);
        if queue.stop || queue.names.contains(name) {
            return;
        }
        if queue.names.len() >= MAX_PENDING {
            queue.overflow = true;
        } else {
            queue.names.insert(name.to_string());
        }
        drop(queue);
        self.inner.wake.notify_one();
    }

    /// How it stands, for `status`.
    pub fn status(&self) -> serde_json::Value {
        let state = lock(&self.inner.state).clone();
        let pending = lock(&self.inner.queue).names.len();
        json!({"to": self.to.to_string_lossy(), "ok": state.ok, "error": state.error, "pending": pending, "copied": state.copied})
    }

    fn stop(&self, abandon: bool) {
        let mut queue = lock(&self.inner.queue);
        queue.stop = true;
        queue.abandon |= abandon;
        drop(queue);
        self.inner.wake.notify_all();
    }

    /// The last sweep, then the end; waited for no longer than `within`.
    pub fn finish(&self, within: Duration) {
        self.stop(false);
        if let Some(done) = lock(&self.done).take() {
            let _ = done.recv_timeout(within);
        }
    }

    /// The end without a last sweep and without waiting: for a proxy that is let go of.
    pub fn abandon(&self) {
        self.stop(true);
    }
}

/// Starts mirroring `session` as `mirror` says: from now on the session hands every file it
/// writes to the mirror, whose thread copies them.
pub(crate) fn start(session: &Arc<Session>, mirror: &Mirror) -> Arc<Replica> {
    let inner = Arc::new(Inner { queue: Mutex::default(), wake: Condvar::new(), state: Mutex::new(State { ok: true, error: None, copied: 0 }) });
    let (tell, done) = std::sync::mpsc::sync_channel(1);
    let to = mirror.target(session.dir());
    let work = Work { inner: inner.clone(), source: session.dir().to_path_buf(), target: to.clone(), retry: mirror.retry, session: Arc::downgrade(session) };
    let started = std::thread::Builder::new().name("geist-mirror".into()).spawn(move || {
        work.run();
        let _ = tell.send(());
    });
    if let Err(e) = started {
        *lock(&inner.state) = State { ok: false, error: Some(format!("the mirror's thread could not be started: {e}")), copied: 0 };
    }
    let replica = Arc::new(Replica { to, inner, done: Mutex::new(Some(done)) });
    session.mirror_into(replica.clone());
    replica
}

/// The mirror's thread.
struct Work {
    inner: Arc<Inner>,
    source: PathBuf,
    target: PathBuf,
    retry: Duration,
    /// Not held: the session is the proxy's; the mirror only writes into its index.
    session: Weak<Session>,
}

impl Work {
    fn run(self) {
        // Everything the first time: what was written before the mirror began.
        let mut sweep = true;
        // While copying fails: when it is tried again.
        let mut failing: Option<Instant> = None;
        let mut top_at = Instant::now() + TOP_EVERY;
        loop {
            let (names, stop) = {
                let mut queue = lock(&self.inner.queue);
                loop {
                    if queue.stop {
                        break;
                    }
                    let now = Instant::now();
                    let until = match failing {
                        // Nothing is copied meanwhile, and nothing kept: the attempt that
                        // follows is a sweep.
                        Some(at) => {
                            if !queue.names.is_empty() || queue.overflow {
                                queue.names.clear();
                                queue.overflow = false;
                                sweep = true;
                            }
                            if now >= at {
                                break;
                            }
                            at
                        }
                        None if !queue.names.is_empty() || queue.overflow || now >= top_at => break,
                        None => top_at,
                    };
                    queue = self.inner.wake.wait_timeout(queue, until - now).unwrap_or_else(|e| e.into_inner()).0;
                }
                if queue.abandon {
                    return;
                }
                sweep |= std::mem::take(&mut queue.overflow);
                (std::mem::take(&mut queue.names), queue.stop)
            };
            let now = Instant::now();
            let top = now >= top_at;
            if top {
                top_at = now + TOP_EVERY;
            }
            let copied = self.round(&names, sweep || stop || failing.is_some(), top);
            match copied {
                Ok(n) => {
                    sweep = false;
                    failing = None;
                    let mut state = lock(&self.inner.state);
                    state.copied += n;
                    if !state.ok {
                        (state.ok, state.error) = (true, None);
                        drop(state);
                        self.note(true, None);
                    }
                }
                Err(e) => {
                    sweep = true;
                    failing = Some(Instant::now() + self.retry);
                    let error = e.to_string();
                    let mut state = lock(&self.inner.state);
                    let first = state.ok;
                    (state.ok, state.error) = (false, Some(error.clone()));
                    drop(state);
                    // Said once, when it begins to fail; not again while it goes on failing.
                    if first {
                        self.note(false, Some(&error));
                    }
                }
            }
            if stop {
                return;
            }
        }
    }

    /// One round: the names given, or everything (`sweep`); the top level as well when it
    /// is due. Returns how many files were copied.
    fn round(&self, names: &HashSet<String>, sweep: bool, top: bool) -> io::Result<u64> {
        private_dirs(&self.target)?;
        if sweep {
            return self.sweep(Path::new(""), true, 0);
        }
        let mut copied = 0;
        for name in names {
            copied += u64::from(self.copy(name)?);
        }
        if top {
            copied += self.sweep(Path::new(""), false, 0)?;
        }
        Ok(copied)
    }

    /// Copies what differs between the session and its copy under `rel`: the files of that
    /// directory, and with `deep` those of the directories below.
    fn sweep(&self, rel: &Path, deep: bool, depth: usize) -> io::Result<u64> {
        let dir = self.source.join(rel);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(said(&dir, e)),
        };
        let mut copied = 0;
        for entry in entries {
            let entry = entry.map_err(|e| said(&dir, e))?;
            let Ok(name) = entry.file_name().into_string() else { continue };
            // A file on its way in, under its temporary name: it is copied once it is there.
            if name.ends_with(".tmp") {
                continue;
            }
            let rel_name = rel.join(&name);
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() && deep && depth < MAX_DEPTH {
                private_dirs(&self.target.join(&rel_name))?;
                copied += self.sweep(&rel_name, deep, depth + 1)?;
            } else if kind.is_file() {
                let rel_name = rel_name.to_string_lossy();
                if self.differs(&rel_name) {
                    copied += u64::from(self.copy(&rel_name)?);
                }
            }
        }
        Ok(copied)
    }

    /// Whether the copy of `name` is not what the session has: missing, of another size, or
    /// (for a file that is written whole) older.
    fn differs(&self, name: &str) -> bool {
        let (Ok(ours), Ok(copy)) = (fs::metadata(self.source.join(name)), fs::metadata(self.target.join(name))) else { return true };
        let newer = || matches!((ours.modified(), copy.modified()), (Ok(ours), Ok(copy)) if ours > copy);
        ours.len() != copy.len() || (!appended(name) && newer())
    }

    /// Copies one file of the session, by its name relative to it. False when there was
    /// nothing to copy (it is gone, it is no file, the copy is up to date).
    fn copy(&self, name: &str) -> io::Result<bool> {
        // Only what lies below the session, by a name the session itself gave.
        if name.is_empty() || name.starts_with('/') || name.split('/').any(|part| part == ".." || part.is_empty()) {
            return Ok(false);
        }
        let from = self.source.join(name);
        match fs::symlink_metadata(&from) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(said(&from, e)),
        }
        let to = self.target.join(name);
        if let Some(parent) = to.parent() {
            private_dirs(parent)?;
        }
        if appended(name) { copy_tail(&from, &to) } else { copy_whole(&from, &to) }
    }

    /// One line in the session's index: the mirror fails, or works again.
    fn note(&self, ok: bool, error: Option<&str>) {
        let Some(session) = self.session.upgrade() else { return };
        let mut line = json!({"kind": "mirror", "t": crate::render::index_time(session.now()), "ok": ok, "to": self.target.to_string_lossy()});
        if let Some(error) = error {
            line["error"] = error.into();
        }
        let _ = session.append(&line, false);
    }
}

/// Whether the session only ever appends to the file `name`: its copy is then brought up to
/// date from where it ends.
fn appended(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or(name);
    name == "index.jsonl"
        || (name.starts_with("raw/") && !name[4..].contains('/') && (file.ends_with(".req") || file.ends_with(".res")))
        || (name.starts_with("raw/conn/") && file.ends_with(".events.jsonl"))
        || (name.starts_with("raw/ws/") && file.ends_with(".jsonl"))
}

/// An error that names the file it happened to.
fn said(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// `dir` and what is missing above it, each made private (0700) as it is made.
fn private_dirs(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| said(dir, e))
}

/// The whole file, to a temporary name beside the copy, then renamed over it: a reader of
/// the copy never meets half of a file that is written whole.
fn copy_whole(from: &Path, to: &Path) -> io::Result<bool> {
    let mut source = match File::open(from) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(said(from, e)),
    };
    let tmp = PathBuf::from(format!("{}.tmp", to.display()));
    let mut copy = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(|e| said(&tmp, e))?;
    io::copy(&mut source, &mut copy).map_err(|e| said(&tmp, e))?;
    drop(copy);
    fs::rename(&tmp, to).map_err(|e| said(to, e))?;
    Ok(true)
}

/// What was appended to `from` since its copy was brought up to date: from where the copy
/// ends. A copy longer than the file (it was made anew) is replaced whole.
fn copy_tail(from: &Path, to: &Path) -> io::Result<bool> {
    let have = match fs::metadata(to) {
        Ok(meta) => Some(meta.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(said(to, e)),
    };
    let mut source = match File::open(from) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(said(from, e)),
    };
    let len = source.metadata().map_err(|e| said(from, e))?.len();
    let start = match have {
        Some(have) if have > len => return copy_whole(from, to),
        Some(have) if have == len => return Ok(false),
        Some(have) => have,
        None => 0,
    };
    source.seek(SeekFrom::Start(start)).map_err(|e| said(from, e))?;
    let mut copy = OpenOptions::new().append(true).create(true).mode(0o600).open(to).map_err(|e| said(to, e))?;
    io::copy(&mut source.take(len - start), &mut copy).map_err(|e| said(to, e))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mirror_inside_the_session_or_around_it_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let session = tmp.path().join("sessions/s1");
        std::fs::create_dir_all(&session).unwrap();
        let refused = |dir: PathBuf| check(&session, &Mirror::to(dir)).expect_err("taken");
        // Inside the session, also below where nothing exists yet.
        assert!(refused(session.join("copy")).contains("inside the session"), "{}", refused(session.join("copy")));
        assert!(refused(session.join("raw/x/y")).contains("inside the session"));
        // The copy would be the session itself: the sessions directory as the mirror.
        assert!(refused(tmp.path().join("sessions")).contains("the session itself"));
        // The same through a link.
        std::os::unix::fs::symlink(tmp.path().join("sessions"), tmp.path().join("link")).unwrap();
        assert!(refused(tmp.path().join("link")).contains("the session itself"));
        assert!(refused(tmp.path().join("link/s1/deeper")).contains("inside the session"));
        // Elsewhere is fine, also beside the sessions directory and above it.
        check(&session, &Mirror::to(tmp.path().join("share"))).unwrap();
        check(&session, &Mirror::to(tmp.path().to_path_buf())).unwrap();
        assert_eq!(Mirror::to(tmp.path().join("share")).target(&session), tmp.path().join("share/s1"));
    }
}
