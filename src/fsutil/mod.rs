//! Filesystem helpers: private files and directories, atomic durable writes,
//! locks, zeroing, full reads, and file identity. Temporary files are in
//! `temp`.
//!
//! The platform-specific parts are in `unix` and `windows`, which export the
//! same functions (imported as `sys`). There is no fallback for other
//! platforms: owner-only access and file identity couldn't be guaranteed, so
//! the program doesn't build there (see `main`).

mod temp;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
use windows as sys;

pub use temp::{TempFile, destroy_if_leftover, has_temp_name, is_temp_in_use};

use crate::units::format_size;
use anyhow::{Context, Result, anyhow};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use sys::FileInfo;

/// Creates `path` and any missing parents, accessible only to the current
/// user. Existing directories are left as they are.
pub fn create_private_dir_all(path: &Path) -> Result<()> {
    sys::create_private_dirs(path)
        .with_context(|| format!("could not create directory {}", path.display()))
}

/// Creates `path` (user-only if `private`) and opens it for writing. Fails
/// if anything is there already, a symbolic link included, so the file is
/// always a new one: never one that has another name (see
/// `commands::crypt::Output`, which opens an existing file itself).
pub fn create_output_file(path: &Path, private: bool) -> io::Result<File> {
    if private {
        return sys::create_private_file(path);
    }
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Regular,
    Directory,
    /// A block device on Unix; a volume or a drive on Windows.
    Storage,
    CharDevice,
    Other,
}

/// Returns the kind of the open file, not of whatever is at its path by now.
pub fn file_kind(file: &File) -> io::Result<FileKind> {
    sys::file_kind(file)
}

/// Takes an exclusive lock on `file`, blocking until it is free. The lock is
/// held until `file` is closed.
///
/// Returns `Ok` without a lock where locking is unsupported.
pub fn lock(file: &File) -> io::Result<()> {
    match file.lock() {
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(()),
        locked => locked,
    }
}

fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Writes a file atomically and durably: temp file, fsync, rename, fsync dir.
pub fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    (|| -> Result<()> {
        let mut tmp = TempFile::beside(path)?;
        tmp.file().write_all(contents)?;
        tmp.replace()
    })()
    .with_context(|| format!("could not write {}", path.display()))
}

/// Errors if anything is at `path`, so that callers that never overwrite can
/// refuse before doing any work. Symlinks aren't followed: even a dangling
/// one holds the name that [`TempFile::persist`] needs free.
pub fn ensure_absent(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(already_there(path));
    }
    Ok(())
}

fn already_there(path: &Path) -> anyhow::Error {
    anyhow!(
        "{} already exists; refusing to overwrite it",
        path.display()
    )
}

/// Syncs the directory containing `path`, so that an entry created or renamed
/// there survives a crash. Best effort: errors are ignored.
///
/// A no-op on Windows, where a directory can't be opened as a file and there
/// is no supported way to flush one.
pub fn sync_parent(path: &Path) {
    if let Ok(dir) = File::open(dir_of(path)) {
        let _ = dir.sync_all();
    }
}

/// Overwrites of at least this many bytes are announced: they take a while.
const SLOW_TO_OVERWRITE: u64 = 100_000_000;

pub fn announce_overwrite(path: &Path, size: u64) {
    if size >= SLOW_TO_OVERWRITE {
        eprintln!("erasing {} ({})...", path.display(), format_size(size));
    }
}

/// Overwrites `start..end` of `file` with zeros, in place. Not synced.
pub fn zero_range(file: &mut File, start: u64, end: u64) -> io::Result<()> {
    let zeros = vec![0u8; (end - start).min(1 << 20) as usize];
    file.seek(SeekFrom::Start(start))?;
    let mut left = end - start;
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    Ok(())
}

/// Reads until `buf` is full or EOF.
pub fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Whether `path` itself is a regular file: symlinks aren't followed.
fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

/// Whether `path` still names the open `file`. Symlinks aren't followed.
fn is_still_at(file: &File, path: &Path) -> bool {
    match (FileInfo::of(file), FileInfo::at(path)) {
        (Ok(ours), Ok(there)) => ours.id == there.id,
        _ => false,
    }
}

/// Whether `a` and `b`, opened at `a_path` and `b_path`, are one file under
/// whatever names: a hard link or a symlink to a file is that file.
///
/// Falls back to comparing canonical paths if either has no file ID (a device
/// may not, on Windows), rather than answering `false`: this check is what
/// keeps output from overwriting the key it was made with.
pub fn is_same_file(a: &File, a_path: &Path, b: &File, b_path: &Path) -> bool {
    match (FileInfo::of(a), FileInfo::of(b)) {
        (Ok(a), Ok(b)) => a.id == b.id,
        _ => is_same_path(a_path, b_path),
    }
}

fn is_same_path(a: &Path, b: &Path) -> bool {
    matches!(
        (fs::canonicalize(a), fs::canonicalize(b)),
        (Ok(a), Ok(b)) if a == b
    )
}

/// Whether `file`, opened at `path`, is a regular file whose only name is
/// `path`, as a leftover temp file is (see [`destroy_if_leftover`]).
///
/// `false` if `path` is a symlink (or any other reparse point, on Windows) or
/// the file has another hard link. Checked on the open handle as well as at
/// the path: the handle is the file that would be overwritten, whatever is at
/// the path by then.
fn is_only_at(file: &File, path: &Path) -> bool {
    let alone = |info: &FileInfo| info.is_regular() && info.links == 1;
    match (FileInfo::at(path), FileInfo::of(file)) {
        (Ok(there), Ok(ours)) => alone(&there) && alone(&ours) && there.id == ours.id,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::temp_path;

    #[test]
    fn a_file_is_told_from_every_other_whatever_it_is_called() {
        let dir = temp_path("fsutil-identity");
        fs::create_dir_all(&dir).unwrap();
        let (key, link, other) = (dir.join("key"), dir.join("link"), dir.join("other"));
        fs::write(&key, b"key").unwrap();
        fs::write(&other, b"other").unwrap();
        fs::hard_link(&key, &link).unwrap();
        let open = |path: &Path| File::open(path).unwrap();

        let ours = open(&key);
        assert!(is_same_file(&ours, &key, &open(&key), &key));
        assert!(is_same_file(&ours, &key, &open(&link), &link));
        assert!(!is_same_file(&ours, &key, &open(&other), &other));

        assert!(is_still_at(&ours, &key) && is_still_at(&ours, &link));
        assert!(!is_still_at(&ours, &other));
        assert!(!is_still_at(&ours, &dir.join("nothing")));

        assert!(!is_only_at(&ours, &key) && !is_only_at(&ours, &link));
        assert!(!is_only_at(&ours, &other));
        assert!(is_only_at(&open(&other), &other));

        assert_eq!(file_kind(&ours).unwrap(), FileKind::Regular);
    }
}
