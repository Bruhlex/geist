//! Marks: what a person or a program has said about the exchanges of a session — a
//! bookmark, a highlight colour, a strikethrough — and which of them are selected.
//!
//! They live in `marks.json` in the session directory:
//!
//! ```json
//! {"version":1,"entries":{"12":{"bookmark":true,"highlight":"red","strike":false}},"selection":[12,13]}
//! ```
//!
//! `entries` is keyed by an exchange's number; `highlight` is one of [`COLOURS`] or absent;
//! an entry with nothing set is not in the map. `selection` is in the order things were
//! selected.
//!
//! The file belongs to nobody in particular: the window and the command line both change
//! it, also while a proxy is recording into the same directory (which itself never looks
//! at it). So a change is made by [`update`] and in no other way: under an exclusive lock
//! on `marks.lock` it reads the file, changes what was read, writes the result to a
//! temporary file and renames that over `marks.json`. Two writers therefore never lose
//! each other's change, and a reader — which takes no lock — finds the file whole, as it
//! was before a change or after it.
//!
//! A file that cannot be read as marks (cut short, not JSON, not this shape) does not keep
//! a session from opening: [`load`] and [`update`] set it aside as `marks.json.broken` and
//! go on with no marks. [`read`] only looks.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde_json::{Map, Value, json};

/// The colours an exchange can be highlighted in: powhttp's eight.
pub const COLOURS: [&str; 8] = ["red", "orange", "yellow", "green", "blue", "purple", "pink", "gray"];

const FILE: &str = "marks.json";
const BROKEN: &str = "marks.json.broken";
const LOCK: &str = "marks.lock";
const TEMPORARY: &str = "marks.json.tmp";

/// What is said about one exchange.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Mark {
    pub bookmark: bool,
    /// One of [`COLOURS`].
    pub highlight: Option<String>,
    pub strike: bool,
}

impl Mark {
    /// Nothing is set: such a mark is not kept.
    pub fn is_empty(&self) -> bool {
        *self == Mark::default()
    }
}

/// The marks of a session.
#[derive(Debug, Default, Clone)]
pub struct Marks {
    /// By the exchange's number (`seq`).
    pub entries: BTreeMap<u64, Mark>,
    /// The exchanges that are selected, in the order they were.
    pub selection: Vec<u64>,
}

fn invalid(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.into())
}

/// The file's content as marks, or why it is none. A colour this version does not know is
/// read as no colour: the rest of the file is still good.
fn parse(bytes: &[u8]) -> io::Result<Marks> {
    let file: Value = serde_json::from_slice(bytes).map_err(|e| invalid(e.to_string()))?;
    let file = file.as_object().ok_or_else(|| invalid("not a JSON object"))?;
    let mut marks = Marks::default();
    match file.get("entries") {
        None | Some(Value::Null) => {}
        Some(Value::Object(entries)) => {
            for (seq, entry) in entries {
                let seq: u64 = seq.parse().map_err(|_| invalid(format!("entry {seq:?}: not an exchange's number")))?;
                let entry = entry.as_object().ok_or_else(|| invalid(format!("entry {seq}: not an object")))?;
                let flag = |name: &str| entry.get(name).and_then(Value::as_bool).unwrap_or(false);
                let highlight = entry.get("highlight").and_then(Value::as_str).filter(|colour| COLOURS.contains(colour));
                let mark = Mark { bookmark: flag("bookmark"), highlight: highlight.map(str::to_string), strike: flag("strike") };
                if !mark.is_empty() {
                    marks.entries.insert(seq, mark);
                }
            }
        }
        Some(_) => return Err(invalid("\"entries\" is not an object")),
    }
    match file.get("selection") {
        None | Some(Value::Null) => {}
        Some(Value::Array(selection)) => {
            for seq in selection {
                marks.selection.push(seq.as_u64().ok_or_else(|| invalid(format!("selection: {seq} is not an exchange's number")))?);
            }
        }
        Some(_) => return Err(invalid("\"selection\" is not a list")),
    }
    Ok(marks)
}

/// The marks as the file's one line.
fn render(marks: &Marks) -> String {
    let mut entries = Map::new();
    for (seq, mark) in &marks.entries {
        let mut entry = Map::new();
        entry.insert("bookmark".into(), mark.bookmark.into());
        if let Some(colour) = &mark.highlight {
            entry.insert("highlight".into(), colour.as_str().into());
        }
        entry.insert("strike".into(), mark.strike.into());
        entries.insert(seq.to_string(), Value::Object(entry));
    }
    let mut text = json!({"version": 1, "entries": entries, "selection": marks.selection}).to_string();
    text.push('\n');
    text
}

/// The marks of the session in `session_dir`, without changing anything there: no marks
/// when there is no `marks.json`, an error when there is one that cannot be read as marks.
/// For whoever may not write to the session (the Data API).
pub fn read(session_dir: &Path) -> io::Result<Marks> {
    // Looked at before it is opened: a FIFO of that name would be waited on for good.
    match crate::files::read_regular(&session_dir.join(FILE)) {
        Ok(bytes) => parse(&bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Marks::default()),
        Err(e) => Err(e),
    }
}

/// The lock every change is made under. Held until the file is dropped.
fn lock(session_dir: &Path) -> io::Result<File> {
    // Never through a link, and never something that is not a file (a FIFO would be
    // waited on): the directory may have been made by somebody else.
    crate::files::regular_or_absent(&session_dir.join(LOCK))?;
    let file = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(session_dir.join(LOCK))?;
    file.lock()?;
    Ok(file)
}

/// What is in `marks.json`, for whoever holds the lock: a file that is no marks is set
/// aside as `marks.json.broken` (over an older one), and there are then no marks.
fn read_locked(session_dir: &Path) -> io::Result<Marks> {
    match read(session_dir) {
        Ok(marks) => Ok(marks),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            fs::rename(session_dir.join(FILE), session_dir.join(BROKEN))?;
            Ok(Marks::default())
        }
        Err(e) => Err(e),
    }
}

/// The marks of the session in `session_dir`. No `marks.json` is no marks. One that cannot
/// be read as marks is set aside as `marks.json.broken`, and there are no marks; where it
/// cannot be set aside (a session that may only be read) it stays, and there are no marks
/// all the same. Never fails: marks must not keep a session from opening.
pub fn load(session_dir: &Path) -> Marks {
    match read(session_dir) {
        Ok(marks) => marks,
        // Under the lock, and read again there: a writer may have been at it meanwhile,
        // and what it wrote must not be what is set aside.
        Err(e) if e.kind() == io::ErrorKind::InvalidData => lock(session_dir).and_then(|_lock| read_locked(session_dir)).unwrap_or_default(),
        Err(_) => Marks::default(),
    }
}

/// Changes the marks of the session in `session_dir` and returns them as they then are:
/// `change` is given what is in the file (nothing, when there is none or it had to be set
/// aside) and what it leaves is written. Entries with nothing set are dropped. A highlight
/// that is not one of [`COLOURS`] is refused (`InvalidInput`), and nothing is written.
///
/// Whoever else changes the marks meanwhile waits: the reading, the change and the writing
/// happen under an exclusive lock on `marks.lock`, and the file is replaced by renaming a
/// whole one over it. `change` must not call `update` on the same session.
pub fn update(session_dir: &Path, change: impl FnOnce(&mut Marks)) -> io::Result<Marks> {
    let _lock = lock(session_dir)?;
    let mut marks = read_locked(session_dir)?;
    change(&mut marks);
    for (seq, mark) in &marks.entries {
        if let Some(colour) = mark.highlight.as_deref().filter(|colour| !COLOURS.contains(colour)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("exchange {seq}: {colour:?} is not a highlight colour (one of {})", COLOURS.join(", "))));
        }
    }
    marks.entries.retain(|_, mark| !mark.is_empty());
    let temporary = session_dir.join(TEMPORARY);
    // Whatever has that name goes first (a link itself, not what it points at), and the
    // file is then made new: `create_new` refuses a name that exists, a link included, so
    // nothing outside the directory is ever written through one.
    match fs::remove_file(&temporary) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| file.write_all(render(&marks).as_bytes()))
        .and_then(|()| fs::rename(&temporary, session_dir.join(FILE)));
    if let Err(e) = written {
        let _ = fs::remove_file(&temporary);
        return Err(e);
    }
    Ok(marks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_one_line_in_the_format_and_reads_back() {
        let mut marks = Marks::default();
        marks.entries.insert(12, Mark { bookmark: true, highlight: Some("red".into()), strike: false });
        marks.selection = vec![12, 13];
        let text = render(&marks);
        assert_eq!(text, "{\"version\":1,\"entries\":{\"12\":{\"bookmark\":true,\"highlight\":\"red\",\"strike\":false}},\"selection\":[12,13]}\n");
        let back = parse(text.as_bytes()).unwrap();
        assert!(back.entries == marks.entries && back.selection == marks.selection);
        // What is absent is not set; what is not known is passed over.
        let sparse = parse(br#"{"version":2,"entries":{"3":{"strike":true,"note":"x"},"4":{}},"later":true}"#).unwrap();
        assert_eq!(sparse.entries.keys().copied().collect::<Vec<_>>(), [3]);
        assert!(sparse.entries[&3] == Mark { strike: true, ..Mark::default() } && sparse.selection.is_empty());
        for not in [&b""[..], b"null", b"[]", b"{\"entries\":[]}", b"{\"entries\":{\"-1\":{}}}", b"{\"entries\":{\"1\":true}}", b"{\"selection\":[\"1\"]}", b"{\"selection\":3}"] {
            assert_eq!(parse(not).map(|_| ()).map_err(|e| e.kind()), Err(io::ErrorKind::InvalidData), "{}", String::from_utf8_lossy(not));
        }
    }
}
