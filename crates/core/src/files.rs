//! Reading files out of a directory somebody else may have made.
//!
//! A session directory can be received from anywhere, and a name in it need not be a
//! file: opening a FIFO for reading waits until somebody writes to it, which nobody does.
//! What is read as a file is therefore looked at first, and anything that is not a regular
//! file (after links are followed) is an error said at once. The check and the opening are
//! two steps; that is enough against a directory as it was handed over, and is not meant
//! against somebody changing it at that moment.

use std::fs::File;
use std::io;
use std::path::Path;

fn not_regular(path: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{} is not a regular file", path.display()))
}

/// Opens `path` for reading when it is a regular file. `NotFound` when nothing is there,
/// `InvalidData` when what is there is something else (a FIFO, a socket, a directory).
pub fn open_regular(path: &Path) -> io::Result<File> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_regular(path));
    }
    File::open(path)
}

/// The content of `path` when it is a regular file; as [`open_regular`] otherwise.
pub fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut open_regular(path)?, &mut bytes)?;
    Ok(bytes)
}

/// `path` itself, links not followed, is a regular file or is not there: what a file this
/// program is about to create, lock or replace must be.
pub fn regular_or_absent(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_file() => Ok(()),
        Ok(_) => Err(not_regular(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
