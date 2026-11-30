//! Marks: bookmarks, highlights, strikethrough and the selection of a session, kept in its
//! `marks.json` by whoever changes them.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{Value, json};
use geist_core::marks::{self, COLOURS, Mark, Marks};

fn file(dir: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join("marks.json")).unwrap()).unwrap()
}

#[test]
fn a_mark_round_trips() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // Nothing there: nothing marked, and reading makes no file.
    let none = marks::load(dir);
    assert!(none.entries.is_empty() && none.selection.is_empty());
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0, "reading the marks of a session wrote into it");

    let written = marks::update(dir, |m| {
        m.entries.insert(12, Mark { bookmark: true, highlight: Some("red".into()), strike: false });
        m.entries.insert(7, Mark { strike: true, ..Mark::default() });
        m.selection = vec![12, 13];
    })
    .unwrap();
    // The format, to the letter: a version, entries by number, the selection in its order.
    assert_eq!(
        std::fs::read_to_string(dir.join("marks.json")).unwrap().trim_end(),
        r#"{"version":1,"entries":{"7":{"bookmark":false,"strike":true},"12":{"bookmark":true,"highlight":"red","strike":false}},"selection":[12,13]}"#
    );
    assert_eq!(std::fs::metadata(dir.join("marks.json")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!dir.join("marks.json.tmp").exists());

    let read = marks::load(dir);
    assert!(read.entries == written.entries && read.selection == written.selection);
    assert!(read.entries[&12] == Mark { bookmark: true, highlight: Some("red".into()), strike: false });
    assert!(read.entries[&7] == Mark { bookmark: false, highlight: None, strike: true });
    assert_eq!(read.selection, [12, 13]);

    // A change sees what is there and keeps what it does not touch.
    marks::update(dir, |m| {
        assert!(m.entries[&12].bookmark);
        m.entries.entry(12).or_default().highlight = Some("purple".into());
        m.selection.clear();
    })
    .unwrap();
    let read = marks::load(dir);
    assert!(read.entries[&12] == Mark { bookmark: true, highlight: Some("purple".into()), strike: false });
    assert!(read.entries[&7].strike && read.selection.is_empty());
    // Every colour there is can be written and read.
    for (i, colour) in COLOURS.iter().enumerate() {
        marks::update(dir, |m| m.entries.entry(100 + i as u64).or_default().highlight = Some(colour.to_string())).unwrap();
    }
    let read = marks::load(dir);
    assert_eq!((0..8).map(|i| read.entries[&(100 + i)].highlight.clone().unwrap()).collect::<Vec<_>>(), COLOURS);
    assert_eq!(COLOURS, ["red", "orange", "yellow", "green", "blue", "purple", "pink", "gray"]);
}

#[test]
fn an_empty_mark_leaves_the_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    marks::update(dir, |m| {
        m.entries.insert(1, Mark { bookmark: true, ..Mark::default() });
        m.entries.insert(2, Mark { highlight: Some("blue".into()), ..Mark::default() });
        m.entries.insert(3, Mark::default());
    })
    .unwrap();
    assert_eq!(file(dir)["entries"], json!({"1": {"bookmark": true, "strike": false}, "2": {"bookmark": false, "highlight": "blue", "strike": false}}));

    // Taking the last thing off an entry takes the entry out of the map.
    let after = marks::update(dir, |m| {
        m.entries.get_mut(&1).unwrap().bookmark = false;
    })
    .unwrap();
    assert_eq!(after.entries.keys().copied().collect::<Vec<_>>(), [2], "what update returns is what it wrote");
    assert_eq!(file(dir), json!({"version": 1, "entries": {"2": {"bookmark": false, "highlight": "blue", "strike": false}}, "selection": []}));
    marks::update(dir, |m| m.entries.get_mut(&2).unwrap().highlight = None).unwrap();
    assert_eq!(file(dir), json!({"version": 1, "entries": {}, "selection": []}));
    assert!(marks::load(dir).entries.is_empty());
}

#[test]
fn an_unknown_colour_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    marks::update(dir, |m| m.entries.entry(1).or_default().bookmark = true).unwrap();
    let before = std::fs::read(dir.join("marks.json")).unwrap();
    for colour in ["teal", "Red", "", "red ", "strikethrough"] {
        let refused = marks::update(dir, |m| {
            m.entries.entry(2).or_default().highlight = Some(colour.to_string());
            m.entries.entry(1).or_default().strike = true;
        })
        .err()
        .unwrap_or_else(|| panic!("{colour:?} was taken for a colour"));
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput, "{refused}");
        assert!(refused.to_string().contains("red, orange, yellow, green, blue, purple, pink, gray"), "{refused}");
        // Nothing of a refused change is written, not the part that was fine either.
        assert_eq!(std::fs::read(dir.join("marks.json")).unwrap(), before, "{colour:?}");
    }
    // A colour in the file that this version does not know is no reason to lose the rest.
    std::fs::write(dir.join("marks.json"), r#"{"version":1,"entries":{"5":{"bookmark":true,"highlight":"teal","strike":false}},"selection":[5]}"#).unwrap();
    let read = marks::load(dir);
    assert!(read.entries[&5] == Mark { bookmark: true, highlight: None, strike: false });
    assert_eq!(read.selection, [5]);
    assert!(!dir.join("marks.json.broken").exists());
}

#[test]
fn a_corrupt_marks_file_is_set_aside() {
    for corrupt in [&b"{\"version\":1,\"entries\":{\"12\":{\"bookm"[..], b"", b"\xff\xfe not json", b"[1,2,3]", br#"{"version":1,"entries":{"x":{}},"selection":[]}"#] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("marks.json"), corrupt).unwrap();
        // The session still opens: nothing is marked, and the file is kept for whoever
        // wants to look at it.
        let read = marks::load(dir);
        assert!(read.entries.is_empty() && read.selection.is_empty());
        assert_eq!(std::fs::read(dir.join("marks.json.broken")).unwrap(), corrupt);
        assert!(!dir.join("marks.json").exists());
        // Reading again finds nothing and breaks nothing.
        assert!(marks::load(dir).entries.is_empty());
        assert_eq!(std::fs::read(dir.join("marks.json.broken")).unwrap(), corrupt);

        // A change to a corrupt file starts anew and sets it aside as well.
        std::fs::remove_file(dir.join("marks.json.broken")).unwrap();
        std::fs::write(dir.join("marks.json"), corrupt).unwrap();
        let written = marks::update(dir, |m| {
            assert!(m.entries.is_empty(), "a corrupt file was read as marks");
            m.entries.entry(3).or_default().bookmark = true;
        })
        .unwrap();
        assert_eq!(written.entries.keys().copied().collect::<Vec<_>>(), [3]);
        assert_eq!(std::fs::read(dir.join("marks.json.broken")).unwrap(), corrupt);
        assert_eq!(file(dir)["entries"], json!({"3": {"bookmark": true, "strike": false}}));
    }

    // Looking without the right to change anything (the Data API) sets nothing aside.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("marks.json"), b"{").unwrap();
    assert!(marks::read(tmp.path()).is_err());
    assert_eq!(std::fs::read(tmp.path().join("marks.json")).unwrap(), b"{");
    assert!(!tmp.path().join("marks.json.broken").exists() && !tmp.path().join("marks.lock").exists());
    assert!(marks::read(&tmp.path().join("nothing-here")).unwrap().entries.is_empty());
}

#[test]
fn two_writers_lose_no_mark() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let writers: Vec<_> = (0..2u64)
        .map(|writer| {
            let dir = dir.clone();
            std::thread::spawn(move || {
                for i in 0..200u64 {
                    let seq = writer * 1000 + i + 1;
                    marks::update(&dir, |m| {
                        m.entries.entry(seq).or_default().bookmark = true;
                        m.selection.push(seq);
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    // A reader in between never meets half a file.
    let reader = {
        let dir = dir.clone();
        std::thread::spawn(move || {
            for _ in 0..200 {
                let _: Marks = marks::load(&dir);
                assert!(!dir.join("marks.json.broken").exists(), "a reader took a file that was being replaced for a corrupt one");
            }
        })
    };
    for writer in writers {
        writer.join().unwrap();
    }
    reader.join().unwrap();
    let all = marks::load(&dir);
    assert_eq!(all.entries.len(), 400);
    assert!(all.entries.values().all(|mark| mark.bookmark));
    let mut selected = all.selection.clone();
    selected.sort_unstable();
    assert_eq!(selected, (1..=200).chain(1001..=1200).collect::<Vec<u64>>());
}

/// Runs `job` on a thread of its own and fails when it has not returned in ten seconds:
/// a read that blocks on a FIFO must fail the test, not hang the suite. `release` is run
/// when it did block, to let the thread go.
fn within_ten_seconds<T: Send + 'static>(what: &str, release: impl FnOnce(), job: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(job());
    });
    match rx.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(got) => got,
        Err(_) => {
            release();
            panic!("{what} did not return: it blocks on something that is not a regular file");
        }
    }
}

fn mkfifo(path: &Path) {
    assert!(std::process::Command::new("mkfifo").arg(path).status().unwrap().success());
}

/// A session directory somebody else made may hold `marks.json.tmp` as a link to a file of
/// the user's. Writing the marks must not write through it.
#[test]
fn a_temporary_file_that_is_a_link_is_not_written_through() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    std::fs::create_dir(&dir).unwrap();
    let victim = tmp.path().join("victim.txt");
    std::fs::write(&victim, "precious user file\n").unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("marks.json.tmp")).unwrap();

    let written = marks::update(&dir, |m| m.selection = vec![4]).unwrap();
    assert_eq!(written.selection, [4]);
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious user file\n", "the link's target was written over");
    let now = std::fs::symlink_metadata(dir.join("marks.json")).unwrap();
    assert!(now.file_type().is_file(), "marks.json is the link that was planted");
    assert_eq!(file(&dir)["selection"], json!([4]));
    assert!(std::fs::symlink_metadata(dir.join("marks.json.tmp")).is_err(), "the temporary file is still there");

    // The same for the lock: a link there is not opened, and nothing is written.
    let other = tmp.path().join("other");
    std::fs::create_dir(&other).unwrap();
    std::os::unix::fs::symlink(&victim, other.join("marks.lock")).unwrap();
    let refused = marks::update(&other, |m| m.selection = vec![1]).unwrap_err();
    assert!(refused.to_string().contains("marks.lock") && refused.to_string().contains("not a regular file"), "{refused}");
    assert!(!other.join("marks.json").exists());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious user file\n");
}

/// `marks.json` (or the lock) as a FIFO: opening one for reading waits for a writer that
/// never comes. It is not marks, and is said so at once.
#[test]
fn marks_that_are_a_fifo_do_not_block() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    std::fs::create_dir(&dir).unwrap();
    mkfifo(&dir.join("marks.json"));
    let fifo = dir.join("marks.json");
    let release = {
        let fifo = fifo.clone();
        move || drop(std::fs::OpenOptions::new().write(true).open(&fifo))
    };
    let at = dir.clone();
    let (read, loaded, updated) = within_ten_seconds("reading marks.json", release, move || {
        let read = marks::read(&at).map(|_| ()).map_err(|e| (e.kind(), e.to_string()));
        let loaded = marks::load(&at);
        // By now it was set aside, as any file that is no marks.
        let updated = marks::update(&at, |m| m.selection = vec![2]).map(|m| m.selection).map_err(|e| e.to_string());
        (read, loaded, updated)
    });
    let (kind, said) = read.unwrap_err();
    assert_eq!(kind, std::io::ErrorKind::InvalidData, "{said}");
    assert!(said.contains("not a regular file"), "{said}");
    assert!(loaded.entries.is_empty() && loaded.selection.is_empty());
    assert_eq!(updated, Ok(vec![2]));
    assert!(std::fs::symlink_metadata(dir.join("marks.json")).unwrap().file_type().is_file());

    let other = tmp.path().join("other");
    std::fs::create_dir(&other).unwrap();
    mkfifo(&other.join("marks.lock"));
    let lock = other.join("marks.lock");
    let release = move || drop(std::fs::OpenOptions::new().read(true).open(&lock));
    let at = other.clone();
    let refused = within_ten_seconds("locking the marks", release, move || marks::update(&at, |m| m.selection = vec![1]).map(|_| ()).map_err(|e| e.to_string()));
    assert!(refused.unwrap_err().contains("not a regular file"));
}
