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
//!
//! **A copy of its own, and nothing through a link.** The copy is a directory the mirror
//! makes itself: `DIR/<session name>` that is there already and holds anything (the copy of
//! an earlier session of the same name), or is a link, is refused at start, and so is a
//! session path without a name of its own (`.`). Others may write into a shared folder: the
//! mirror holds its copy's directory open and does everything relative to it, and never
//! follows a link in it. A file written whole goes to a temporary name made anew (whatever
//! had that name is removed first, a link as a link); a file that is appended to is
//! appended to only when it is a regular file with no other name, else it is replaced
//! whole; a directory of the copy that is a link stops the round, and the mirror fails as
//! it fails when the share is gone. The session's auto-save marker
//! ([`crate::autosave::MARKER`]) is never copied: the copy is not a session another proxy
//! may take for one of its own and remove.

use std::collections::HashSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime};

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

    /// Where the copy of the session in `session_dir` goes: `DIR/<session name>`. `None` for
    /// a session path without a name of its own (`.`, `..`, `/`), whose copy would be `DIR`
    /// itself.
    pub fn target(&self, session_dir: &Path) -> Option<PathBuf> {
        session_dir.file_name().map(|name| self.dir.join(name))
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
///
/// Refuses as well a copy that would be merged into what is there: `DIR/<session name>`
/// that is a link, no directory, or a directory that holds anything (an empty one is
/// taken); and a session path without a name of its own. What cannot be looked at now (the
/// share is not there yet) is not refused: the mirror fails, says so, and tries again.
pub fn check(session_dir: &Path, mirror: &Mirror) -> Result<(), String> {
    let Some(named) = mirror.target(session_dir) else {
        return Err(format!("the session {} has no name of its own for its copy to have: its copy would be {} itself", session_dir.display(), mirror.dir.display()));
    };
    let session = resolved(session_dir);
    let (dir, target) = (resolved(&mirror.dir), resolved(&named));
    if target == session {
        return Err(format!("the copy of the session would be the session itself ({})", session.display()));
    }
    if dir.starts_with(&session) || target.starts_with(&session) {
        return Err(format!("it is inside the session ({}), which would then copy itself", session.display()));
    }
    if session.starts_with(&target) {
        return Err(format!("the session ({}) is inside its own copy ({})", session.display(), target.display()));
    }
    match fs::symlink_metadata(&named) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("{} is a link: the copy goes into a directory the mirror makes itself, never through a link", named.display()))
        }
        Ok(meta) if !meta.is_dir() => Err(format!("{} is there already, and is not a directory", named.display())),
        Ok(_) if fs::read_dir(&named).is_ok_and(|mut entries| entries.next().is_some()) => Err(format!(
            "{} is there already and holds files (the copy of an earlier session of the same name?): a copy is never merged into another; move it away, or give the session another name",
            named.display()
        )),
        _ => Ok(()),
    }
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
/// writes to the mirror, whose thread copies them. `None` for a session without a name of
/// its own, which [`check`] refuses before.
pub(crate) fn start(session: &Arc<Session>, mirror: &Mirror) -> Option<Arc<Replica>> {
    let inner = Arc::new(Inner { queue: Mutex::default(), wake: Condvar::new(), state: Mutex::new(State { ok: true, error: None, copied: 0 }) });
    let (tell, done) = std::sync::mpsc::sync_channel(1);
    let to = mirror.target(session.dir())?;
    let work = Work {
        inner: inner.clone(),
        source: session.dir().to_path_buf(),
        dir: mirror.dir.clone(),
        name: session.dir().file_name()?.to_os_string(),
        target: to.clone(),
        copy: None,
        made: false,
        retry: mirror.retry,
        session: Arc::downgrade(session),
    };
    let started = std::thread::Builder::new().name("geist-mirror".into()).spawn(move || {
        work.run();
        let _ = tell.send(());
    });
    if let Err(e) = started {
        *lock(&inner.state) = State { ok: false, error: Some(format!("the mirror's thread could not be started: {e}")), copied: 0 };
    }
    let replica = Arc::new(Replica { to, inner, done: Mutex::new(Some(done)) });
    session.mirror_into(replica.clone());
    Some(replica)
}

/// The mirror's thread.
struct Work {
    inner: Arc<Inner>,
    source: PathBuf,
    /// The mirror's directory (`DIR`), and the name of the copy in it.
    dir: PathBuf,
    name: OsString,
    /// `DIR/<name>`, for what is said.
    target: PathBuf,
    /// The copy's directory, held open while copying works: everything is done relative
    /// to it. Let go of when a round fails, and opened again with the next attempt.
    copy: Option<Dir>,
    /// The mirror has made (or taken, empty) the copy's directory: when it is there later,
    /// it is its own.
    made: bool,
    retry: Duration,
    /// Not held: the session is the proxy's; the mirror only writes into its index.
    session: Weak<Session>,
}

impl Work {
    fn run(mut self) {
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
                    self.copy = None;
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
    fn round(&mut self, names: &HashSet<String>, sweep: bool, top: bool) -> io::Result<u64> {
        if self.copy.is_none() {
            self.copy = Some(self.open_copy()?);
        }
        let Some(copy) = self.copy.as_ref() else { return Ok(0) };
        if sweep {
            return self.sweep(copy, Path::new(""), true, 0);
        }
        let mut copied = 0;
        for name in names {
            copied += u64::from(self.copy(copy, name)?);
        }
        if top {
            copied += self.sweep(copy, Path::new(""), false, 0)?;
        }
        Ok(copied)
    }

    /// The copy's directory, open: made the first time (`DIR` above it as well, when
    /// missing), taken when it is there and empty; when the mirror made it before (and a
    /// round failed since), taken as it is, or made again when it is gone. Never a link.
    fn open_copy(&mut self) -> io::Result<Dir> {
        // `DIR` as it was named: links followed there, it is the user's own choice.
        private_dirs(&self.dir)?;
        let parent = Dir::open(&self.dir).map_err(|e| said(&self.dir, e))?;
        let name = self.name.as_os_str();
        match parent.make(name) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let copy = parent.sub(name).map_err(|e| said(&self.target, e))?;
                if !self.made {
                    if !copy.is_empty().map_err(|e| said(&self.target, e))? {
                        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{}: there already, with files in it: a copy is never merged into another", self.target.display())));
                    }
                    // Taken empty: private as one the mirror makes (as far as it may say so).
                    copy.private();
                }
                self.made = true;
                return Ok(copy);
            }
            Err(e) => return Err(said(&self.target, e)),
        }
        self.made = true;
        parent.sub(name).map_err(|e| said(&self.target, e))
    }

    /// Copies what differs between the session and its copy under `rel` (whose directory
    /// in the copy is `into`): the files of that directory, and with `deep` those of the
    /// directories below.
    fn sweep(&self, into: &Dir, rel: &Path, deep: bool, depth: usize) -> io::Result<u64> {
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
            // The auto-save marker is the session's alone.
            if name.ends_with(".tmp") || (rel.as_os_str().is_empty() && name == crate::autosave::MARKER) {
                continue;
            }
            let rel_name = rel.join(&name);
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() && deep && depth < MAX_DEPTH {
                let below = into.sub_made(OsStr::new(&name)).map_err(|e| said(&self.target.join(&rel_name), e))?;
                copied += self.sweep(&below, &rel_name, deep, depth + 1)?;
            } else if kind.is_file() {
                let rel_name = rel_name.to_string_lossy();
                if self.differs(into, &name, &rel_name) {
                    copied += u64::from(copy_file(&self.source.join(&*rel_name), into, &name, appended(&rel_name)).map_err(|e| said(&self.target.join(&*rel_name), e))?);
                }
            }
        }
        Ok(copied)
    }

    /// Whether the copy of `name` (relative to the session; `leaf` in `into`) is not what
    /// the session has: missing, no regular file, of another size, or (for a file that is
    /// written whole) older.
    fn differs(&self, into: &Dir, leaf: &str, name: &str) -> bool {
        let (Ok(ours), Ok(Some(copy))) = (fs::metadata(self.source.join(name)), into.stat(OsStr::new(leaf))) else { return true };
        let newer = || matches!(ours.modified(), Ok(ours) if ours > modified(&copy));
        !is_regular(&copy) || ours.len() != copy.st_size as u64 || (!appended(name) && newer())
    }

    /// Copies one file of the session, by its name relative to it, into the copy (`copy`,
    /// its directory). False when there was nothing to copy (it is gone, it is no file, the
    /// copy is up to date).
    fn copy(&self, copy: &Dir, name: &str) -> io::Result<bool> {
        // Only what lies below the session, by a name the session itself gave; never the
        // auto-save marker.
        if name.is_empty() || name.starts_with('/') || name.split('/').any(|part| part == ".." || part == "." || part.is_empty()) || name == crate::autosave::MARKER {
            return Ok(false);
        }
        let from = self.source.join(name);
        match fs::symlink_metadata(&from) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(said(&from, e)),
        }
        // The directories on the way, each made when missing, none through a link.
        let mut parts: Vec<&str> = name.split('/').collect();
        let leaf = parts.pop().unwrap_or(name);
        let mut below: Option<Dir> = None;
        let mut at = PathBuf::new();
        for part in parts {
            at.push(part);
            let next = below.as_ref().unwrap_or(copy).sub_made(OsStr::new(part)).map_err(|e| said(&self.target.join(&at), e))?;
            below = Some(next);
        }
        copy_file(&from, below.as_ref().unwrap_or(copy), leaf, appended(name)).map_err(|e| said(&self.target.join(name), e))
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

/// The last error of the system, as an `io::Error`.
fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a name with a NUL in it"))
}

fn is_regular(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFREG
}

fn modified(stat: &libc::stat) -> SystemTime {
    let (secs, nanos) = (stat.st_mtime, stat.st_mtime_nsec);
    let since = Duration::new(secs.unsigned_abs(), u32::try_from(nanos).unwrap_or(0));
    if secs >= 0 { SystemTime::UNIX_EPOCH + since } else { SystemTime::UNIX_EPOCH - since }
}

/// A directory of the copy, held open. Everything in it is done relative to it, by name,
/// and a link in it is never followed: not to open a directory below it, not to write a
/// file.
struct Dir(OwnedFd);

/// What is in the copy under the name of a file that is appended to.
enum Appendable {
    Missing,
    /// A regular file of this user's with no other name, open for appending, and its length.
    Ours(File, u64),
    /// Anything else: a link, a directory, a file with another name as well. It is
    /// replaced whole.
    Other,
}

impl Dir {
    /// The directory at `path`, links followed (the mirror's own directory, as named).
    fn open(path: &Path) -> io::Result<Dir> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL in it"))?;
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(last_error());
        }
        Ok(Dir(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Makes the directory `name` in this one, private (0700). An error when anything has
    /// that name already.
    fn make(&self, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        if unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    /// The directory `name` in this one, opened; never through a link.
    fn sub(&self, name: &OsStr) -> io::Result<Dir> {
        let c = c_name(name)?;
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            let e = last_error();
            // Said as what it is.
            return Err(match self.stat(name) {
                Ok(Some(stat)) if stat.st_mode & libc::S_IFMT == libc::S_IFLNK => io::Error::other("a link where a directory of the copy belongs: not followed"),
                Ok(Some(stat)) if stat.st_mode & libc::S_IFMT != libc::S_IFDIR => io::Error::other("not a directory"),
                _ => e,
            });
        }
        Ok(Dir(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// The directory `name` in this one, made (0700) when it is not there; never through a
    /// link.
    fn sub_made(&self, name: &OsStr) -> io::Result<Dir> {
        match self.make(name) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        self.sub(name)
    }

    /// Makes it private (0700), as far as this user may.
    fn private(&self) {
        unsafe { libc::fchmod(self.0.as_raw_fd(), 0o700) };
    }

    /// Whether there is nothing in it.
    fn is_empty(&self) -> io::Result<bool> {
        let c = c_name(OsStr::new("."))?;
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(last_error());
        }
        let dir = unsafe { libc::fdopendir(fd) };
        if dir.is_null() {
            let e = last_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let mut empty = true;
        loop {
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                empty = false;
                break;
            }
        }
        unsafe { libc::closedir(dir) };
        Ok(empty)
    }

    /// What `name` in this one is, the link itself for a link; `None` when nothing is.
    fn stat(&self, name: &OsStr) -> io::Result<Option<libc::stat>> {
        let c = c_name(name)?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstatat(self.0.as_raw_fd(), c.as_ptr(), stat.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let e = last_error();
            return if e.kind() == io::ErrorKind::NotFound { Ok(None) } else { Err(e) };
        }
        Ok(Some(unsafe { stat.assume_init() }))
    }

    /// A new file `name` (0600), made anew: an error when anything has that name, and
    /// never opened through a link.
    fn create(&self, name: &OsStr) -> io::Result<File> {
        let c = c_name(name)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), c.as_ptr(), flags, 0o600 as libc::c_uint) };
        if fd < 0 {
            return Err(last_error());
        }
        Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// The file `name` as a file that is appended to finds it ([`Appendable`]).
    fn appendable(&self, name: &OsStr) -> io::Result<Appendable> {
        match self.stat(name)? {
            None => return Ok(Appendable::Missing),
            Some(stat) if !is_regular(&stat) => return Ok(Appendable::Other),
            Some(_) => {}
        }
        let c = c_name(name)?;
        // Not blocking: what is opened may have been put there in between (a FIFO would
        // wait for a reader for ever); not through a link.
        let flags = libc::O_WRONLY | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), c.as_ptr(), flags) };
        if fd < 0 {
            let e = last_error();
            return match e.kind() {
                io::ErrorKind::NotFound => Ok(Appendable::Missing),
                _ if e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENXIO) => Ok(Appendable::Other),
                _ => Err(e),
            };
        }
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        // Looked at once more as it was opened.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(last_error());
        }
        let stat = unsafe { stat.assume_init() };
        let ours = is_regular(&stat) && stat.st_nlink == 1 && stat.st_uid == unsafe { libc::geteuid() };
        Ok(if ours { Appendable::Ours(file, stat.st_size as u64) } else { Appendable::Other })
    }

    /// Removes `name` (a link as the link); nothing when it is not there.
    fn remove(&self, name: &OsStr) -> io::Result<()> {
        let c = c_name(name)?;
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), 0) } != 0 {
            let e = last_error();
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Renames `from` to `to`, both in this directory: what had the name `to` is replaced
    /// (a link as the link).
    fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let (from, to) = (c_name(from)?, c_name(to)?);
        if unsafe { libc::renameat(self.0.as_raw_fd(), from.as_ptr(), self.0.as_raw_fd(), to.as_ptr()) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }
}

/// Copies the session's file `from` to `name` in `into`: from where the copy ends for a
/// file that is `appended` to, else whole.
fn copy_file(from: &Path, into: &Dir, name: &str, appended: bool) -> io::Result<bool> {
    if appended { copy_tail(from, into, name) } else { copy_whole(from, into, name) }
}

/// The whole file, to a temporary name beside the copy, then renamed over it: a reader of
/// the copy never meets half of a file that is written whole. Whatever had the temporary
/// name is removed first (a link as the link), and the file is made anew under it.
fn copy_whole(from: &Path, into: &Dir, name: &str) -> io::Result<bool> {
    let mut source = match File::open(from) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(said(from, e)),
    };
    let tmp = format!("{name}.tmp");
    into.remove(OsStr::new(&tmp))?;
    let mut copy = into.create(OsStr::new(&tmp))?;
    io::copy(&mut source, &mut copy)?;
    drop(copy);
    into.rename(OsStr::new(&tmp), OsStr::new(name))?;
    Ok(true)
}

/// What was appended to `from` since its copy was brought up to date: from where the copy
/// ends. A copy longer than the file (it was made anew), or one that is not a regular file
/// of the copy's own (a link, a file with another name too), is replaced whole.
fn copy_tail(from: &Path, into: &Dir, name: &str) -> io::Result<bool> {
    let mut source = match File::open(from) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(said(from, e)),
    };
    let len = source.metadata().map_err(|e| said(from, e))?.len();
    let (mut copy, start) = match into.appendable(OsStr::new(name))? {
        Appendable::Missing => (into.create(OsStr::new(name))?, 0),
        Appendable::Ours(_, have) if have == len => return Ok(false),
        Appendable::Ours(file, have) if have < len => (file, have),
        Appendable::Ours(..) | Appendable::Other => return copy_whole(from, into, name),
    };
    source.seek(SeekFrom::Start(start)).map_err(|e| said(from, e))?;
    io::copy(&mut source.take(len - start), &mut copy)?;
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
        assert_eq!(Mirror::to(tmp.path().join("share")).target(&session), Some(tmp.path().join("share/s1")));
        // A session path without a name of its own: its copy would be the mirror's
        // directory itself.
        for nameless in [".", "..", "/", "sessions/.."] {
            let refused = check(Path::new(nameless), &Mirror::to(tmp.path().join("share"))).expect_err(nameless);
            assert!(refused.contains("no name"), "{nameless}: {refused}");
        }
    }
}
