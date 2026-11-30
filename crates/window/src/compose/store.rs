//! What the Compose tab keeps between runs, as files in the proxy's configuration
//! directory:
//!
//! - `compose.json`: the saved requests, in folders ([`Saved`]);
//! - `compose-history.json`: the last [`HISTORY_MAX`] requests that were sent, each with
//!   the exchange it made ([`History`]);
//! - `compose-open.json`: the drafts that are open, saved or not, so that a restart loses
//!   nothing ([`Open`]).
//!
//! Each is written to a temporary file beside it and renamed into place, so a crash leaves
//! the old file or the new one, never half of one. A file that cannot be read as what it
//! should be (not this shape, not JSON, not text) is set aside as `<name>.broken` and the
//! tab starts empty: the next save does not write over what a person might still want to
//! rescue. A file that cannot be read at all (no permission) is left alone, and nothing is
//! written to it for as long as the window is open.
//!
//! **More than one window.** The files belong to every window of this user at once. A
//! window therefore never writes what it has in memory over a file: under a lock on the
//! directory it reads the file as it is now, puts its own changes into that (`merged`:
//! saved requests and open drafts by their id, the history by adding), and writes the
//! result. For that it remembers what it last read or wrote (its `base`): what differs
//! from the base is what this window changed.
//!
//! These files hold whatever the requests hold: cookies and tokens among it. They are the
//! machine's own, like the sessions.

use std::io;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::draft::{Body, Draft};

pub const SAVED_FILE: &str = "compose.json";
pub const HISTORY_FILE: &str = "compose-history.json";
pub const OPEN_FILE: &str = "compose-open.json";

/// How many sent requests the history keeps.
pub const HISTORY_MAX: usize = 200;
/// A body larger than this is not kept in the history.
pub const HISTORY_BODY_MAX: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Folder {
    pub name: String,
    pub drafts: Vec<Draft>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Saved {
    pub folders: Vec<Folder>,
}

/// One request that was sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    pub draft: Draft,
    /// The exchange it made, and the session that exchange is in.
    pub seq: u64,
    pub session: PathBuf,
    /// Seconds since 1970.
    pub at: u64,
    /// How it ended, once that is known.
    #[serde(default)]
    pub status: Option<u16>,
    /// How large the body was that is not kept here (over [`HISTORY_BODY_MAX`]).
    #[serde(default)]
    pub body_dropped: Option<u64>,
}

/// The requests that were sent, the newest first.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct History {
    pub sent: Vec<Sent>,
}

/// The drafts that are open in the tab, and which of them is in front.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Open {
    pub drafts: Vec<Draft>,
    pub active: usize,
}

/// What was made of a file when it was read.
pub struct Read<T> {
    pub value: T,
    /// What happened, when something did.
    pub said: Option<String>,
    /// The file is there and could not be read (no permission, a disk that fails): what
    /// it holds is not known, so nothing may be written over it.
    pub unreadable: bool,
}

/// Reads `name` in `dir`. A file that is not there is the default; one that cannot be
/// read as `T` (not this shape, not JSON, not even text) is set aside as `<name>.broken`
/// and is the default too. One that cannot be read at all stays where it is and is said
/// to be `unreadable`.
fn read<T: DeserializeOwned + Default>(dir: &Path, name: &str) -> Read<T> {
    let path = dir.join(name);
    let bytes = match geist_core::files::read_regular(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Read { value: T::default(), said: None, unreadable: false },
        Err(e) => {
            let said = format!("{} could not be read ({e}): it is left as it is, and nothing is written to it from this window", path.display());
            return Read { value: T::default(), said: Some(said), unreadable: true };
        }
    };
    // From the bytes: a file that is no text is as much "not what this program wrote" as
    // one that is no JSON.
    match serde_json::from_slice(&bytes) {
        Ok(value) => Read { value, said: None, unreadable: false },
        Err(e) => {
            let aside = dir.join(format!("{name}.broken"));
            let moved = match std::fs::rename(&path, &aside) {
                Ok(()) => format!("it was set aside as {}", aside.display()),
                Err(why) => format!("and it could not be set aside ({why})"),
            };
            Read { value: T::default(), said: Some(format!("{} is not what this program wrote ({e}): {moved}", path.display())), unreadable: false }
        }
    }
}

#[cfg(test)]
fn load<T: DeserializeOwned + Default>(dir: &Path, name: &str) -> (T, Option<String>) {
    let read = read(dir, name);
    (read.value, read.said)
}

/// The lock every write of these files is made under: on the directory itself, so that
/// no file of its own is needed. Held until the file is dropped.
fn lock(dir: &Path) -> io::Result<std::fs::File> {
    std::fs::create_dir_all(dir)?;
    let held = std::fs::File::open(dir)?;
    held.lock()?;
    Ok(held)
}

/// Writes `value` as `name` in `dir`: into a temporary file, then renamed.
fn write<T: Serialize>(dir: &Path, name: &str, value: &T) -> io::Result<()> {
    let text = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    // In the same directory, so that the rename is one step; private, as what it replaces;
    // under a name nobody can have put a link at.
    let mut file = tempfile::Builder::new().prefix(&format!(".{name}.")).suffix(".tmp").tempfile_in(dir)?;
    io::Write::write_all(&mut file, &text)?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name)).map_err(|e| e.error)?;
    Ok(())
}

/// Writes `value` as `name` in `dir`, whatever is there: for the tests, which lay files out.
#[cfg(test)]
fn save<T: Serialize>(dir: &Path, name: &str, value: &T) -> io::Result<()> {
    let _lock = lock(dir)?;
    write(dir, name, value)
}

/// Changes `name` in `dir` as two windows can without losing each other's work: under
/// the lock, what is in the file now is read, `merge` makes of it what is to be there, and
/// that is written and returned (with what there was to say about the reading). A file
/// that cannot be read is an error, and nothing is written.
fn update<T: Serialize + DeserializeOwned + Default>(dir: &Path, name: &str, merge: impl FnOnce(T) -> T) -> io::Result<(T, Option<String>)> {
    let _lock = lock(dir)?;
    let now = read::<T>(dir, name);
    if now.unreadable {
        return Err(io::Error::other(now.said.unwrap_or_default()));
    }
    let merged = merge(now.value);
    write(dir, name, &merged)?;
    Ok((merged, now.said))
}

/// What tells one sent request from another: its exchange, that exchange's session, and
/// when it was sent.
pub type SentKey = (u64, PathBuf, u64);

impl Saved {
    #[cfg(test)]
    pub fn load(dir: &Path) -> (Saved, Option<String>) {
        load(dir, SAVED_FILE)
    }

    pub fn read(dir: &Path) -> Read<Saved> {
        read(dir, SAVED_FILE)
    }

    /// `disk` (what is in the file now) with what was changed here since `base` (what
    /// this window last read or wrote): requests made or changed here are put in, those
    /// removed here are taken out, and everything else is as another window left it. A
    /// request is told by its id, a folder by its name.
    pub fn merged(&self, base: &Saved, disk: Saved) -> Saved {
        // Nobody else has written: what is here is what is to be there, as it is.
        if disk == *base {
            return self.clone();
        }
        fn place(saved: &Saved, id: u64) -> Option<(&str, &Draft)> {
            saved.find(id).map(|(f, d)| (saved.folders[f].name.as_str(), &saved.folders[f].drafts[d]))
        }
        let has = |saved: &Saved, name: &str| saved.folders.iter().any(|folder| folder.name == name);
        let mut out = disk;
        for gone in base.folders.iter().flat_map(|folder| &folder.drafts).filter(|draft| self.find(draft.id).is_none()) {
            out.remove(gone.id);
        }
        for folder in &self.folders {
            if !has(base, &folder.name) && !has(&out, &folder.name) {
                out.folders.push(Folder { name: folder.name.clone(), drafts: Vec::new() });
            }
            for draft in &folder.drafts {
                if place(base, draft.id) == Some((folder.name.as_str(), draft)) {
                    continue;
                }
                let folder_at = |out: &Saved| out.folders.iter().position(|have| have.name == folder.name);
                match (out.find(draft.id), folder_at(&out)) {
                    (Some((f, d)), Some(at)) if f == at => out.folders[f].drafts[d] = draft.clone(),
                    _ => {
                        out.remove(draft.id);
                        let at = folder_at(&out).unwrap_or_else(|| {
                            out.folders.push(Folder { name: folder.name.clone(), drafts: Vec::new() });
                            out.folders.len() - 1
                        });
                        out.folders[at].drafts.push(draft.clone());
                    }
                }
            }
        }
        // A folder that was removed or renamed here goes, unless another window has put
        // something into it meanwhile.
        for gone in base.folders.iter().filter(|folder| !has(self, &folder.name)) {
            if let Some(at) = out.folders.iter().position(|folder| folder.name == gone.name && folder.drafts.is_empty()) {
                out.folders.remove(at);
            }
        }
        out
    }

    /// Writes what was changed here since `base` into the file, as [`Saved::merged`] says,
    /// and takes what is then there: `self` and `base` are both the file's content after.
    pub fn sync(&mut self, base: &mut Saved, dir: &Path) -> io::Result<Option<String>> {
        let (merged, said) = update(dir, SAVED_FILE, |disk| self.merged(base, disk))?;
        *base = merged.clone();
        *self = merged;
        Ok(said)
    }

    #[cfg(test)]
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        save(dir, SAVED_FILE, self)
    }

    /// Where the saved draft `id` is: its folder and its place there.
    pub fn find(&self, id: u64) -> Option<(usize, usize)> {
        self.folders.iter().enumerate().find_map(|(f, folder)| folder.drafts.iter().position(|d| d.id == id).map(|d| (f, d)))
    }

    pub fn get(&self, id: u64) -> Option<&Draft> {
        self.find(id).map(|(f, d)| &self.folders[f].drafts[d])
    }

    /// Puts `draft` where the saved draft of its id is, or at the end of folder `folder`
    /// (made when there is none yet).
    pub fn put(&mut self, draft: Draft, folder: usize) {
        match self.find(draft.id) {
            Some((f, d)) => self.folders[f].drafts[d] = draft,
            None => {
                if self.folders.is_empty() {
                    self.folders.push(Folder { name: "Requests".into(), drafts: Vec::new() });
                }
                let folder = folder.min(self.folders.len() - 1);
                self.folders[folder].drafts.push(draft);
            }
        }
    }

    pub fn remove(&mut self, id: u64) -> Option<Draft> {
        self.find(id).map(|(f, d)| self.folders[f].drafts.remove(d))
    }

    /// Moves the saved draft `id` to the end of folder `to`.
    pub fn move_to(&mut self, id: u64, to: usize) {
        if to < self.folders.len()
            && let Some(draft) = self.remove(id)
        {
            self.folders[to].drafts.push(draft);
        }
    }

    /// The largest id in use.
    #[cfg(test)]
    pub fn max_id(&self) -> u64 {
        self.folders.iter().flat_map(|f| &f.drafts).map(|d| d.id).max().unwrap_or(0)
    }
}

impl History {
    #[cfg(test)]
    pub fn load(dir: &Path) -> (History, Option<String>) {
        load(dir, HISTORY_FILE)
    }

    pub fn read(dir: &Path) -> Read<History> {
        read(dir, HISTORY_FILE)
    }

    /// What tells the requests of this history apart.
    pub fn keys(&self) -> std::collections::HashSet<SentKey> {
        self.sent.iter().map(Sent::key).collect()
    }

    /// `disk` (what is in the file now) with what was sent here since: the history is
    /// added to. `known` are the requests this window last read or wrote; one of them that
    /// is not in the file any more was pushed out of it and stays out. How a request ended
    /// is taken from here where the file does not know it yet.
    pub fn merged(&self, known: &std::collections::HashSet<SentKey>, disk: History) -> History {
        let mut out = disk;
        let mut new = Vec::new();
        for sent in &self.sent {
            match out.sent.iter_mut().find(|have| have.key() == sent.key()) {
                Some(have) => have.status = have.status.or(sent.status),
                None if !known.contains(&sent.key()) => new.push(sent.clone()),
                None => {}
            }
        }
        out.sent.splice(0..0, new);
        out.sent.truncate(HISTORY_MAX);
        out
    }

    /// Writes what was sent here into the file, as [`History::merged`] says, and takes
    /// what is then there.
    pub fn sync(&mut self, known: &mut std::collections::HashSet<SentKey>, dir: &Path) -> io::Result<Option<String>> {
        let (merged, said) = update(dir, HISTORY_FILE, |disk| self.merged(known, disk))?;
        *known = merged.keys();
        *self = merged;
        Ok(said)
    }

    #[cfg(test)]
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        save(dir, HISTORY_FILE, self)
    }

    /// Notes that `draft` was sent and made exchange `seq` of `session`. The newest is
    /// first; what is beyond [`HISTORY_MAX`] is forgotten, and a body over
    /// [`HISTORY_BODY_MAX`] is not kept (the entry says how large it was).
    pub fn push(&mut self, draft: &Draft, seq: u64, session: &Path, at: u64) {
        let mut draft = draft.clone();
        let size = match &draft.body {
            Body::Text(text) => text.len(),
            Body::Bytes(bytes) => bytes.len(),
            Body::Form(fields) => fields.iter().map(|f| f.name.len() + f.value.len()).sum(),
            Body::None | Body::File(_) => 0,
        };
        let body_dropped = (size > HISTORY_BODY_MAX).then(|| {
            draft.body = Body::None;
            size as u64
        });
        self.sent.insert(0, Sent { draft, seq, session: session.to_path_buf(), at, status: None, body_dropped });
        self.sent.truncate(HISTORY_MAX);
    }
}

impl Sent {
    pub fn key(&self) -> SentKey {
        (self.seq, self.session.clone(), self.at)
    }
}

impl Open {
    #[cfg(test)]
    pub fn load(dir: &Path) -> (Open, Option<String>) {
        load(dir, OPEN_FILE)
    }

    pub fn read(dir: &Path) -> Read<Open> {
        read(dir, OPEN_FILE)
    }

    /// `disk` (what is in the file now) with this window's open drafts: those it has
    /// changed or opened since `base` (what it last read or wrote) are put in, those it
    /// has closed are taken out, and what another window has open stays. The draft in
    /// front is this window's.
    pub fn merged(&self, base: &[Draft], disk: Open) -> Open {
        if disk.drafts == base {
            return self.clone();
        }
        let mut out = disk.drafts;
        out.retain(|have| !base.iter().any(|was| was.id == have.id) || self.drafts.iter().any(|mine| mine.id == have.id));
        for draft in &self.drafts {
            let changed = base.iter().find(|was| was.id == draft.id) != Some(draft);
            match out.iter().position(|have| have.id == draft.id) {
                Some(at) if changed => out[at] = draft.clone(),
                Some(_) => {}
                None => out.push(draft.clone()),
            }
        }
        let front = self.drafts.get(self.active).map(|draft| draft.id);
        let active = out.iter().position(|have| Some(have.id) == front).unwrap_or(0);
        Open { drafts: out, active }
    }

    /// Writes this window's open drafts into the file, as [`Open::merged`] says. `base`
    /// is then what this window has open: the other windows' drafts are theirs.
    pub fn sync(self, base: &mut Vec<Draft>, dir: &Path) -> io::Result<Option<String>> {
        let (_, said) = update(dir, OPEN_FILE, |disk| self.merged(base, disk))?;
        *base = self.drafts;
        Ok(said)
    }

    #[cfg(test)]
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        save(dir, OPEN_FILE, self)
    }
}
