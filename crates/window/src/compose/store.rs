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
//! should be is set aside as `<name>.broken` and the tab starts empty: the next save does
//! not write over what a person might still want to rescue.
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

/// Reads `name` in `dir`. A file that is not there is the default; one that cannot be
/// read as `T` is set aside as `<name>.broken` and is the default too. The second value
/// says what happened, when something did.
fn load<T: DeserializeOwned + Default>(dir: &Path, name: &str) -> (T, Option<String>) {
    let path = dir.join(name);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (T::default(), None),
        Err(e) => return (T::default(), Some(format!("{} could not be read ({e}); it is left as it is", path.display()))),
    };
    match serde_json::from_str(&text) {
        Ok(value) => (value, None),
        Err(e) => {
            let aside = dir.join(format!("{name}.broken"));
            let moved = match std::fs::rename(&path, &aside) {
                Ok(()) => format!("it was set aside as {}", aside.display()),
                Err(why) => format!("and it could not be set aside ({why})"),
            };
            (T::default(), Some(format!("{} is not what this program wrote ({e}): {moved}", path.display())))
        }
    }
}

/// Writes `value` as `name` in `dir`: into a temporary file, then renamed.
fn save<T: Serialize>(dir: &Path, name: &str, value: &T) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let text = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    // In the same directory, so that the rename is one step; private, as what it replaces.
    let mut file = tempfile::Builder::new().prefix(&format!(".{name}.")).suffix(".tmp").tempfile_in(dir)?;
    io::Write::write_all(&mut file, &text)?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name)).map_err(|e| e.error)?;
    Ok(())
}

impl Saved {
    pub fn load(dir: &Path) -> (Saved, Option<String>) {
        load(dir, SAVED_FILE)
    }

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
    pub fn max_id(&self) -> u64 {
        self.folders.iter().flat_map(|f| &f.drafts).map(|d| d.id).max().unwrap_or(0)
    }
}

impl History {
    pub fn load(dir: &Path) -> (History, Option<String>) {
        load(dir, HISTORY_FILE)
    }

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

impl Open {
    pub fn load(dir: &Path) -> (Open, Option<String>) {
        load(dir, OPEN_FILE)
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        save(dir, OPEN_FILE, self)
    }
}
