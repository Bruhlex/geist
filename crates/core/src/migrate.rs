//! The move from the proxy's earlier name: until 2026-11-30 it was called Geist, and
//! its configuration directory `geist`.
//!
//! That directory holds what a person would not want to lose with a new name: the CA (which
//! devices and keychains may trust already), the rules, the Compose drafts, the window's
//! layout, the bridge's pairing token, the WireGuard devices and a saved system proxy state.
//! [`config_dir_in`] copies it to the new one the first time the new one is wanted and is
//! not there. The old directory is only read, then and afterwards: a version of the earlier
//! name may still be in use, and keeps working with it. A system proxy state saved there
//! later is still found: see [`crate::sysproxy::off_or_earlier`].

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::ca::{CONFIG_DIR_NAME, user_config_dir};

/// The name of the configuration directory until 2026-11-30.
pub const EARLIER_CONFIG_DIR_NAME: &str = "geist";

/// The configuration directory of the earlier name: `<config dir>/geist`.
pub fn earlier_config_dir() -> PathBuf {
    user_config_dir().join(EARLIER_CONFIG_DIR_NAME)
}

/// What [`config_dir_in`] copied, from where to where. Printed, it is the line to say so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copied {
    pub from: PathBuf,
    pub to: PathBuf,
}

impl fmt::Display for Copied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "copied the configuration of Geist (this program's name until 2026-11-30) from {} to {}; the old directory is left as it was",
            self.from.display(),
            self.to.display()
        )
    }
}

/// [`config_dir_in`] the user's configuration directory.
pub fn config_dir() -> io::Result<Option<Copied>> {
    config_dir_in(&user_config_dir())
}

/// Copies `<base>/geist` to `<base>/geist` when the one is a directory and nothing
/// at all is at the other; `None`, and nothing done, otherwise.
///
/// Everything in it is copied with its permissions as they are (the CA key and the
/// WireGuard state 0600, the directory 0700); a symbolic link is copied as a link, and a
/// socket or a FIFO (what a proxy left there) is not copied. The copy is made beside the
/// new place and renamed to it when whole: a copy that fails half way leaves no directory
/// that would be taken for the new one. When that fails, the error says so and nothing is
/// left of the copy.
pub fn config_dir_in(base: &Path) -> io::Result<Option<Copied>> {
    let (from, to) = (base.join(EARLIER_CONFIG_DIR_NAME), base.join(CONFIG_DIR_NAME));
    // Anything at the new name, even a link to nowhere, is there on purpose.
    match fs::symlink_metadata(&to) {
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(named(&to, e)),
    }
    match fs::metadata(&from) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(named(&from, e)),
    }
    let tmp = base.join(format!(".{CONFIG_DIR_NAME}.{}.tmp", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let copied = copy_dir(&from, &tmp).and_then(|()| fs::rename(&tmp, &to).map_err(|e| named(&to, e)));
    match copied {
        Ok(()) => Ok(Some(Copied { from, to })),
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            // Another process made the copy in the meantime (the window and the command
            // line, started together): theirs is the one.
            if fs::symlink_metadata(&to).is_ok() {
                return Ok(None);
            }
            Err(io::Error::new(
                e.kind(),
                format!("could not copy the configuration of Geist, this program's earlier name, from {} to {}: {e}", from.display(), to.display()),
            ))
        }
    }
}

fn named(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Copies the directory `from` to `to`, which must not be there, with everything in it.
fn copy_dir(from: &Path, to: &Path) -> io::Result<()> {
    let mode = fs::metadata(from).map_err(|e| named(from, e))?.permissions().mode() & 0o777;
    // Only this user's while it is filled (it holds the CA key); its own mode at the end,
    // when nothing more has to be written into it.
    DirBuilder::new().mode(0o700).create(to).map_err(|e| named(to, e))?;
    for entry in fs::read_dir(from).map_err(|e| named(from, e))? {
        let entry = entry.map_err(|e| named(from, e))?;
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        // Of the entry itself: a link is not followed.
        let kind = entry.file_type().map_err(|e| named(&src, e))?;
        if kind.is_dir() {
            copy_dir(&src, &dst)?;
        } else if kind.is_file() {
            copy_file(&src, &dst)?;
        } else if kind.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| named(&src, e))?;
            std::os::unix::fs::symlink(target, &dst).map_err(|e| named(&dst, e))?;
        }
    }
    fs::set_permissions(to, fs::Permissions::from_mode(mode)).map_err(|e| named(to, e))
}

/// Copies the file `from` to `to`, which must not be there, with its permissions.
fn copy_file(from: &Path, to: &Path) -> io::Result<()> {
    let mut src = File::open(from).map_err(|e| named(from, e))?;
    let mode = src.metadata().map_err(|e| named(from, e))?.permissions().mode() & 0o777;
    let mut dst = OpenOptions::new().write(true).create_new(true).mode(0o600).open(to).map_err(|e| named(to, e))?;
    io::copy(&mut src, &mut dst).map_err(|e| named(to, e))?;
    dst.sync_all().map_err(|e| named(to, e))?;
    // Its own mode once it is written: one of 0400 would not have let it be.
    dst.set_permissions(fs::Permissions::from_mode(mode)).map_err(|e| named(to, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Every entry under `dir`, by its path relative to it: its mode and what it holds (a
    /// file's bytes, a link's target, nothing for a directory).
    fn tree(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        fn walk(root: &Path, dir: &Path, found: &mut BTreeMap<PathBuf, (u32, Vec<u8>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                let held = if meta.is_dir() {
                    walk(root, &path, found);
                    Vec::new()
                } else if meta.file_type().is_symlink() {
                    fs::read_link(&path).unwrap().into_os_string().into_encoded_bytes()
                } else {
                    fs::read(&path).unwrap()
                };
                found.insert(path.strip_prefix(root).unwrap().to_path_buf(), (meta.permissions().mode() & 0o7777, held));
            }
        }
        let mut found = BTreeMap::new();
        found.insert(PathBuf::new(), (fs::metadata(dir).unwrap().permissions().mode() & 0o7777, Vec::new()));
        walk(dir, dir, &mut found);
        found
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    fn write(path: &Path, text: &str, mode: u32) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A configuration directory of the earlier name, as a version of it leaves one.
    fn earlier(base: &Path) -> PathBuf {
        let dir = base.join(EARLIER_CONFIG_DIR_NAME);
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        write(&dir.join("ca.pem"), "-----BEGIN CERTIFICATE-----\n…\n", 0o644);
        write(&dir.join("ca.key"), "-----BEGIN PRIVATE KEY-----\n…\n", 0o600);
        write(&dir.join("rules.json"), "{\"version\":1}\n", 0o644);
        write(&dir.join("compose.json"), "{\"saved\":[]}\n", 0o600);
        write(&dir.join("compose-open.json"), "{\"open\":[]}\n", 0o600);
        write(&dir.join("layout.json"), "{\"split\":0.5}\n", 0o644);
        write(&dir.join("bridge-token"), "token\n", 0o600);
        write(&dir.join("system-proxy.json"), "{\"version\":1}\n", 0o600);
        write(&dir.join(crate::wg::STATE_FILE), "{\"server\":\"key\"}\n", 0o600);
        // A directory of its own, and a link (to a file of the user's elsewhere).
        let sub = dir.join("more");
        DirBuilder::new().mode(0o700).create(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o750)).unwrap();
        write(&sub.join("notes.txt"), "kept\n", 0o640);
        std::os::unix::fs::symlink("../elsewhere/rules.json", dir.join("linked.json")).unwrap();
        dir
    }

    #[test]
    fn the_earlier_directory_is_copied_with_its_modes_and_left_as_it_was() {
        let tmp = tempfile::tempdir().unwrap();
        let from = earlier(tmp.path());
        let before = tree(&from);

        let copied = config_dir_in(tmp.path()).unwrap().expect("nothing was copied");
        let to = tmp.path().join(CONFIG_DIR_NAME);
        assert_eq!(copied, Copied { from: from.clone(), to: to.clone() });
        let said = copied.to_string();
        assert!(said.contains(from.to_str().unwrap()) && said.contains(to.to_str().unwrap()) && !said.contains('\n'), "{said}");

        // The same files, bytes and modes: the key and the WireGuard state 0600, the
        // directory 0700; the link a link to the same place.
        assert_eq!(tree(&to), before);
        assert_eq!(fs::metadata(to.join("ca.key")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&to).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(fs::symlink_metadata(to.join("linked.json")).unwrap().file_type().is_symlink());
        // The old one as it was, and nothing else beside the two.
        assert_eq!(tree(&from), before);
        assert_eq!(names(tmp.path()), vec![CONFIG_DIR_NAME.to_string(), EARLIER_CONFIG_DIR_NAME.to_string()]);

        // Once: the next time the new one is there.
        fs::write(to.join("rules.json"), "{\"version\":1,\"changed\":true}\n").unwrap();
        assert_eq!(config_dir_in(tmp.path()).unwrap(), None);
        assert_eq!(fs::read_to_string(to.join("rules.json")).unwrap(), "{\"version\":1,\"changed\":true}\n");
        assert_eq!(tree(&from), before);
    }

    #[test]
    fn a_ca_that_was_copied_is_the_same_ca() {
        let tmp = tempfile::tempdir().unwrap();
        let from = tmp.path().join(EARLIER_CONFIG_DIR_NAME);
        let made = crate::Ca::load_or_create(&from).unwrap();
        config_dir_in(tmp.path()).unwrap().expect("nothing was copied");
        let to = tmp.path().join(CONFIG_DIR_NAME);
        assert!(crate::Ca::exists(&to));
        let found = crate::Ca::load_or_create(&to).unwrap();
        assert_eq!((found.cert_pem(), found.common_name()), (made.cert_pem(), made.common_name()));
        assert!(found.warnings().is_empty(), "{:?}", found.warnings());
    }

    #[test]
    fn nothing_is_copied_over_a_new_directory_that_is_there() {
        let tmp = tempfile::tempdir().unwrap();
        let from = earlier(tmp.path());
        let to = tmp.path().join(CONFIG_DIR_NAME);
        fs::create_dir(&to).unwrap();
        fs::write(to.join("ca.pem"), "a CA of its own\n").unwrap();
        let (old, new) = (tree(&from), tree(&to));
        assert_eq!(config_dir_in(tmp.path()).unwrap(), None);
        assert_eq!((tree(&from), tree(&to)), (old, new));
        // Even an empty one, or a link to elsewhere: something is there on purpose.
        fs::remove_dir_all(&to).unwrap();
        fs::create_dir(&to).unwrap();
        assert_eq!(config_dir_in(tmp.path()).unwrap(), None);
        assert!(names(&to).is_empty());
        fs::remove_dir(&to).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("nowhere"), &to).unwrap();
        assert_eq!(config_dir_in(tmp.path()).unwrap(), None);
        assert!(!tmp.path().join("nowhere").exists());
    }

    #[test]
    fn without_an_earlier_directory_nothing_is_made() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(config_dir_in(tmp.path()).unwrap(), None);
        assert!(names(tmp.path()).is_empty());
        // A file of that name is not a directory to copy.
        fs::write(tmp.path().join(EARLIER_CONFIG_DIR_NAME), "").unwrap();
        assert_eq!(config_dir_in(tmp.path()).unwrap(), None);
        assert_eq!(names(tmp.path()), vec![EARLIER_CONFIG_DIR_NAME.to_string()]);
        // Nor is a base that is not there.
        assert_eq!(config_dir_in(&tmp.path().join("nowhere")).unwrap(), None);
        assert!(!tmp.path().join("nowhere").exists());
    }

    #[test]
    fn a_copy_that_fails_leaves_nothing_behind() {
        let tmp = tempfile::tempdir().unwrap();
        let from = earlier(tmp.path());
        // A file that cannot be read stops the copy.
        fs::set_permissions(from.join("rules.json"), fs::Permissions::from_mode(0o000)).unwrap();
        let before = tree_without(&from, "rules.json");
        let error = config_dir_in(tmp.path()).unwrap_err().to_string();
        assert!(error.contains("rules.json") && error.contains(from.to_str().unwrap()), "{error}");
        assert_eq!(names(tmp.path()), vec![EARLIER_CONFIG_DIR_NAME.to_string()]);
        assert_eq!(tree_without(&from, "rules.json"), before);
        assert_eq!(fs::metadata(from.join("rules.json")).unwrap().permissions().mode() & 0o777, 0o000);
        // Once it can be read, the copy is made.
        fs::set_permissions(from.join("rules.json"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(config_dir_in(tmp.path()).unwrap().is_some());
        assert_eq!(tree(&tmp.path().join(CONFIG_DIR_NAME)), tree(&from));
    }

    /// [`tree`] of a directory one file of which cannot be read: that one by its mode alone.
    fn tree_without(dir: &Path, unreadable: &str) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        let path = dir.join(unreadable);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut found = tree(dir);
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        found.insert(PathBuf::from(unreadable), (mode & 0o7777, Vec::new()));
        found
    }
}
