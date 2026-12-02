//! Temporary files ([`TempFile`]): where a key is written before it is moved
//! into place without replacing anything, and the cleanup of those that a
//! killed run left behind ([`destroy_if_leftover`]).

use super::{
    FileInfo, already_there, announce_overwrite, dir_of, is_only_at, is_regular_file, is_still_at,
    sync_parent, sys, zero_range,
};
use crate::units::format_size;
use anyhow::{Context, Result, anyhow, bail};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Renames `from` to `to`, in the same directory, without replacing anything:
/// if `to` exists, fails with [`io::ErrorKind::AlreadyExists`] and leaves
/// `from` where it was.
///
/// Checking first and renaming afterwards would race: a rename replaces
/// whatever another run put there in between. Instead `to` is made a hard
/// link to the file, which is atomic and fails if the name is taken, and
/// `from` is then unlinked. A run killed between the two leaves the file
/// whole at `to`, and the next run only unlinks `from` (see
/// [`destroy_if_leftover`]).
///
/// Filesystems without hard links (FAT) fall back to [`claim_and_move`].
fn move_to_new(from: &Path, to: &Path) -> io::Result<()> {
    match fs::hard_link(from, to) {
        Ok(()) => {
            // If this fails, the next run unlinks `from`, as after a kill.
            let _ = fs::remove_file(from);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        // Taken to mean no hard links here. If it failed for another reason
        // that matters, claiming the name fails for it too.
        Err(_) => claim_and_move(from, to),
    }
}

/// [`move_to_new`] without hard links: claims `to` by creating an empty
/// private file there, which fails if the name is taken, then renames `from`
/// over it.
///
/// Unlike a hard link, this leaves `to` empty until the rename. A run killed
/// in between leaves it empty, with the file still at `from` for the next run
/// to destroy.
fn claim_and_move(from: &Path, to: &Path) -> io::Result<()> {
    sys::create_private_file(to)?;
    fs::rename(from, to).inspect_err(|_| {
        // Release the claim.
        let _ = fs::remove_file(to);
    })
}

/// Zeroes `file`, open at `path`, syncs it and deletes it. Deletion is
/// attempted even if zeroing fails, and `NotFound` counts as deleted.
///
/// The file is deleted before it is closed, so that its lock is held for as
/// long as it exists (see [`TempFile`]).
fn zero_and_remove(path: &Path, mut file: File) -> io::Result<()> {
    let zeroed = (|| {
        let len = file.metadata()?.len();
        announce_overwrite(path, len);
        zero_range(&mut file, 0, len)?;
        file.sync_all()
    })();
    let removed = match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
    drop(file);
    zeroed.and(removed)
}

/// Separates the destination's name from the unique part of a temp name.
const TEMP_MARK: &str = ".paddy-";

/// How many files [`TempFile::beside`] creates before giving up, each no
/// longer its own once locked (see [`lock_new`]). Even one is rare: another
/// run's leftover cleanup has to hit the moment between create and lock.
const MAX_TAKEN: usize = 16;

/// Makes the temp names of this process unique.
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// The destination name in the temp name `name`. `None` unless `name` has the
/// form that [`TempFile::beside`] generates:
/// `.<dest>.paddy-<process>-<unique>`, with decimal numbers.
fn dest_name(name: &str) -> Option<&str> {
    let (beside, rest) = name.rsplit_once(TEMP_MARK)?;
    let (process, unique) = rest.split_once('-')?;
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let dest = beside.strip_prefix('.')?;
    (!dest.is_empty() && is_number(process) && is_number(unique)).then_some(dest)
}

fn is_temp_name(name: &str) -> bool {
    dest_name(name).is_some()
}

/// Whether `path` is named as [`TempFile::beside`] names a temp file, which
/// may be in use or a leftover.
pub fn has_temp_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(is_temp_name)
}

/// Whether `path` is a temp file that a run is using: it has a temp name and
/// is locked, which a leftover isn't (see [`TempFile`]). Always `false` where
/// locking is unsupported.
///
/// The lock is only tried, never waited for or kept: waiting would deadlock
/// the caller (see `store::Contact::refuse_while_adding_a_key`).
pub fn is_temp_in_use(path: &Path) -> bool {
    if !has_temp_name(path) || !is_regular_file(path) {
        return false;
    }
    let Ok(file) = File::open(path) else {
        return false;
    };
    matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock))
}

/// Whether `file`, opened at the temp name `path`, is also at its destination
/// (see [`dest_name`]) as a hard link: what a run leaves if it is killed
/// between the link and the unlink in [`move_to_new`].
fn is_in_place(file: &File, path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    let Some(dest) = name.and_then(dest_name) else {
        return false;
    };
    match (FileInfo::of(file), FileInfo::at(&path.with_file_name(dest))) {
        (Ok(ours), Ok(there)) => there.is_regular() && ours.id == there.id,
        _ => false,
    }
}

/// Tries to lock `file`, opened at `path`, without blocking. Returns
/// `Ok(false)` if another run holds the lock, or held it and deleted the file
/// before this lock was taken. Errors if locking is unsupported.
fn lock_in_place(file: &File, path: &Path) -> io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(is_still_at(file, path)),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Locks `file`, which this run just created at `path`, and returns whether
/// it is still there, and so still this run's.
///
/// Between creation and this lock, a run that looks for leftovers finds the
/// file unlocked and may lock it, so the lock is waited for. By the time that
/// run unlocks, it has deleted the file as a leftover (see
/// [`destroy_if_leftover`]) or was only probing and left it alone (see
/// [`is_temp_in_use`]). The wait is short either way: the file is empty.
///
/// Returns `true` where locking is unsupported: no other run can lock the
/// file either, so none treats anything as a leftover.
fn lock_new(file: &File, path: &Path) -> bool {
    loop {
        match file.lock() {
            Ok(()) => return is_still_at(file, path),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return true,
        }
    }
}

/// Zeroes and deletes the temp files in `dir` that killed runs left behind
/// (see [`destroy_if_leftover`]): one may hold a key, or most of one.
/// Failures are reported and otherwise ignored.
fn destroy_leftovers(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut leftovers: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(is_temp_name))
        .map(|entry| entry.path())
        .collect();
    leftovers.sort();
    for path in leftovers {
        match destroy_if_leftover(&path) {
            // Silent for an empty file: it held nothing, and may be one that
            // another run just created and hasn't locked yet (see
            // [`lock_new`]).
            Ok(None | Some(0)) => {}
            Ok(Some(len)) => eprintln!(
                "erased {} ({}): a temporary file that an interrupted run left behind",
                path.display(),
                format_size(len)
            ),
            Err(e) => crate::ui::warn(format!(
                "{} is a temporary file that an interrupted run left behind, and it could not \
                 be erased (it may hold a copy of a key): {e}",
                path.display()
            )),
        }
    }
}

/// Zeroes and deletes the temp file at `path` unless a run is using it, which
/// its lock shows (see [`TempFile`]). Returns the size destroyed, or `None`
/// if nothing was. The lock is taken and held meanwhile, so that no other run
/// destroys the file too.
///
/// A name is all that marks a leftover, and anyone who can write to the
/// directory can give such a name to a link to a file elsewhere, which
/// overwriting would destroy. So only a regular file with no other name is
/// overwritten (see [`is_only_at`]). A symlink is skipped, like anything else
/// that isn't a regular file. A file with another hard link is an error (it
/// may be a linked leftover holding a key), unless the other name is its
/// destination (see [`is_in_place`]): that file is already in place, and only
/// this name for it is removed.
pub fn destroy_if_leftover(path: &Path) -> io::Result<Option<u64>> {
    if !is_regular_file(path) {
        return Ok(None);
    }
    let file = match OpenOptions::new().write(true).open(path) {
        // Another run has just destroyed it.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file?,
    };
    match lock_in_place(&file, path) {
        Ok(true) => {}
        // In use, or locking is unsupported and there is no telling.
        Ok(false) | Err(_) => return Ok(None),
    }
    if is_in_place(&file, path) {
        fs::remove_file(path)?;
        return Ok(None);
    }
    if !is_only_at(&file, path) {
        return Err(io::Error::other(
            "it has another name (a hard link), or was replaced while it was being opened, \
             so it was not overwritten",
        ));
    }
    let len = file.metadata()?.len();
    zero_and_remove(path, file)?;
    Ok(Some(len))
}

/// A private file under a hidden temporary name beside its destination,
/// zeroed and deleted on drop unless it is moved there
/// ([`TempFile::persist`], [`TempFile::replace`]). It is zeroed because it
/// may hold a key; the caveat about overwriting in place at
/// `pad::KeyFile::destroy_message_pad` applies here too.
///
/// The file is locked for as long as it is temporary. A killed run leaves
/// its file behind, but not the lock: that is how the next run to make a
/// temp file in the directory tells a leftover from a file in use, and
/// destroys it (see [`destroy_leftovers`]).
///
/// Locks aren't advisory everywhere: on Windows and on some network
/// filesystems only the handle that holds the lock can use the file. So the
/// file is read and written only through [`TempFile::file`], never opened by
/// its path, which this type doesn't expose.
pub struct TempFile {
    path: PathBuf,
    dest: PathBuf,
    /// Holds the lock. `None` once persisted or destroyed, which leaves
    /// `Drop` nothing to do.
    file: Option<File>,
}

impl TempFile {
    /// Creates and locks `dir/.name.paddy-<process>-<unique>` for the
    /// destination `dir/name`, so that persisting it never leaves the
    /// directory. Destroys the leftovers in `dir` first.
    ///
    /// The name is unique to this file: runs that shared a name beside the
    /// same `dest` would persist and overwrite each other's files.
    pub fn beside(dest: &Path) -> Result<TempFile> {
        let name = dest
            .file_name()
            .ok_or_else(|| anyhow!("{} is not a file path", dest.display()))?
            .to_string_lossy();
        destroy_leftovers(dir_of(dest));
        for _ in 0..MAX_TAKEN {
            let (path, file) = loop {
                let unique = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
                let process = std::process::id();
                let path = dest.with_file_name(format!(".{name}{TEMP_MARK}{process}-{unique}"));
                let file = match sys::create_private_file(&path) {
                    // Taken by a leftover that couldn't be destroyed, from a
                    // run that had this PID, or by something that isn't a
                    // temp file (a link, say).
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    file => file.with_context(|| format!("could not create {}", path.display()))?,
                };
                break (path, file);
            };
            if lock_new(&file, &path) {
                return Ok(TempFile {
                    path,
                    dest: dest.to_path_buf(),
                    file: Some(file),
                });
            }
            // Another run took the unlocked file for a leftover and deleted
            // it (see [`lock_new`]): try again with a new one.
            //
            // If the file is still there, the filesystem couldn't identify it
            // as the one that was created. It has this run's name and is
            // empty, so it is removed rather than left behind, while the lock
            // keeps other runs from destroying it at the same time.
            let _ = fs::remove_file(&path);
        }
        bail!(
            "could not create a temporary file beside {}: each of {MAX_TAKEN} attempts lost \
             its file before it could be locked. Other runs are removing them as leftovers, or \
             this filesystem can't tell one file from another",
            dest.display()
        )
    }

    /// The open file, for writing the contents and reading them back. Its
    /// position is wherever the last use left it: seek before reading.
    pub fn file(&mut self) -> &mut File {
        self.file.as_mut().expect("a temporary file stays open")
    }

    pub fn dest(&self) -> &Path {
        &self.dest
    }

    /// Syncs the file and moves it to `dest`, failing if anything is there.
    /// The check and the move are one atomic step (see [`move_to_new`]).
    pub fn persist(self) -> Result<()> {
        self.move_into_place(false)
    }

    /// Syncs the file and renames it over whatever is at `dest`.
    pub fn replace(self) -> Result<()> {
        self.move_into_place(true)
    }

    fn move_into_place(mut self, overwrite: bool) -> Result<()> {
        // The file stays open until it is in place, so that `Drop` can zero
        // it if a step fails. Closing it afterwards releases the lock.
        self.file()
            .sync_all()
            .with_context(|| format!("could not write {}", self.path.display()))?;
        let moved = if overwrite {
            fs::rename(&self.path, &self.dest)
        } else {
            move_to_new(&self.path, &self.dest)
        };
        match moved {
            Err(e) if !overwrite && e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(already_there(&self.dest));
            }
            moved => moved.with_context(|| format!("could not create {}", self.dest.display()))?,
        }
        sync_parent(&self.dest);
        self.file = None;
        Ok(())
    }

    /// Zeroes and deletes the file, as dropping it does, but reports a
    /// failure: for a discarded copy of a key, where the caller must know if
    /// it is still on disk.
    pub fn destroy(mut self) -> Result<()> {
        let file = self.file.take().expect("a temporary file stays open");
        zero_and_remove(&self.path, file)
            .with_context(|| format!("could not erase {}", self.path.display()))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = zero_and_remove(&self.path, file);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::{ensure_absent, write_atomic};
    use crate::testutil::temp_path;
    use std::io::{Read, Seek, Write};

    /// The file's contents, read through its own handle (see [`TempFile`]).
    fn contents(tmp: &mut TempFile) -> Vec<u8> {
        let mut contents = Vec::new();
        tmp.file().rewind().unwrap();
        tmp.file().read_to_end(&mut contents).unwrap();
        contents
    }

    #[test]
    fn a_temporary_file_appears_whole_or_not_at_all() {
        let dir = temp_path("fsutil-temp");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("key");
        let files = || fs::read_dir(&dir).unwrap().count();

        let mut tmp = TempFile::beside(&dest).unwrap();
        let hidden = tmp.path.clone();
        let name = hidden.file_name().unwrap().to_str().unwrap();
        let ours = format!(".key.paddy-{}-", std::process::id());
        assert!(name.starts_with(&ours), "{name}");
        assert!(is_temp_name(name), "{name}");
        assert_eq!(hidden.parent(), dest.parent());
        tmp.file().write_all(b"half").unwrap();
        assert_eq!(contents(&mut tmp), b"half");
        assert_eq!(files(), 1, "there is nothing beside it");
        drop(tmp);
        assert_eq!(files(), 0);

        let mut tmp = TempFile::beside(&dest).unwrap();
        tmp.file().write_all(b"whole").unwrap();
        assert_eq!(tmp.dest(), dest);
        tmp.persist().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"whole");
        assert_eq!(files(), 1);

        let mut tmp = TempFile::beside(&dest).unwrap();
        tmp.file().write_all(b"other").unwrap();
        let hidden = tmp.path.clone();
        let err = tmp.persist().unwrap_err().to_string();
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert_eq!(fs::read(&dest).unwrap(), b"whole");
        assert_eq!(files(), 1, "the refused file is cleaned up");
        assert!(ensure_absent(&dest).is_err());
        assert!(ensure_absent(&hidden).is_ok());

        write_atomic(&dest, b"replaced").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"replaced");
        assert_eq!(files(), 1);
    }

    #[test]
    fn temporary_files_beside_the_same_file_are_separate() {
        let dir = temp_path("fsutil-separate");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("key");

        let mut first = TempFile::beside(&dest).unwrap();
        first.file().write_all(b"first").unwrap();
        // The leftover cleanup in `beside` must spare `first`, which is locked.
        let mut second = TempFile::beside(&dest).unwrap();
        second.file().write_all(b"second").unwrap();
        assert_ne!(first.path, second.path);
        assert_eq!(contents(&mut first), b"first");
        assert_eq!(contents(&mut second), b"second");

        first.persist().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"first");
        let err = second.persist().unwrap_err().to_string();
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert_eq!(fs::read(&dest).unwrap(), b"first");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn temporary_files_are_known_by_their_names() {
        for name in [
            ".key.paddy-4242-7",
            ".k1.pad.paddy-1-0",
            ".keys.toml.paddy-99-12",
            // The destination's own name contains the mark.
            ".a.paddy-3-4.paddy-1-2",
        ] {
            assert!(is_temp_name(name), "{name}");
        }
        for (name, dest) in [
            (".key.paddy-4242-7", "key"),
            (".k1.pad.paddy-1-0", "k1.pad"),
            (".keys.toml.paddy-99-12", "keys.toml"),
            (".a.paddy-3-4.paddy-1-2", "a.paddy-3-4"),
            ("..hidden.paddy-1-2", ".hidden"),
        ] {
            assert_eq!(dest_name(name), Some(dest), "{name}");
        }
        assert_eq!(dest_name("key"), None);
        assert_eq!(dest_name(".paddy-1-2"), None);
        for name in [
            "key",
            ".key",
            ".lock",
            "keys.toml",
            // Not hidden, no destination name, or no mark.
            "key.paddy-1-2",
            ".paddy-1-2",
            "..paddy-1-2",
            ".key.paddy",
            ".key.Paddy-1-2",
            ".key-paddy-1-2",
            // Anything but two numbers after the mark.
            ".key.paddy-",
            ".key.paddy-1",
            ".key.paddy-1-",
            ".key.paddy--2",
            ".key.paddy-1-2-3",
            ".key.paddy-1-x",
            ".key.paddy-x-2",
            ".key.paddy-notes-1-2",
            ".key.paddy-1-2.bak",
        ] {
            assert!(!is_temp_name(name), "{name}");
        }
    }

    #[test]
    fn leftovers_are_destroyed_and_files_in_use_are_not() {
        let dir = temp_path("fsutil-leftovers");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("key");
        let key = vec![0xA5u8; 70_000];

        let mut in_use = TempFile::beside(&dest).unwrap();
        in_use.file().write_all(b"in use").unwrap();
        assert_eq!(destroy_if_leftover(&in_use.path).unwrap(), None);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        // Unlocked leftovers, of this key and of another. An open handle
        // keeps the contents readable after the unlink.
        let leftovers = [
            ".key.paddy-4242-7",
            ".key.paddy-4242-8",
            ".other.paddy-4242-3",
        ];
        let watched: Vec<File> = leftovers
            .iter()
            .map(|name| {
                fs::write(dir.join(name), &key).unwrap();
                File::open(dir.join(name)).unwrap()
            })
            .collect();
        // Like a file that a run has created but not yet locked.
        let empty = dir.join(".key.paddy-4242-9");
        fs::write(&empty, b"").unwrap();
        // None of these is a temp name.
        let kept = [
            ".lock",
            "other",
            ".key.paddy-notes-4242-1",
            "key.paddy-4242-2",
        ];
        for name in kept {
            fs::write(dir.join(name), b"keep").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("other"), dir.join(".link.paddy-4242-5")).unwrap();

        let tmp = TempFile::beside(&dest).unwrap();
        for (name, mut watched) in leftovers.iter().zip(watched) {
            assert!(!dir.join(name).exists(), "{name}");
            let mut left = Vec::new();
            watched.read_to_end(&mut left).unwrap();
            assert_eq!(left, vec![0u8; key.len()], "{name}");
        }
        assert!(!empty.exists());
        for name in kept {
            assert_eq!(fs::read(dir.join(name)).unwrap(), b"keep", "{name}");
        }
        #[cfg(unix)]
        assert!(fs::symlink_metadata(dir.join(".link.paddy-4242-5")).is_ok());
        assert_eq!(contents(&mut in_use), b"in use");

        let temporary = || {
            let names = fs::read_dir(&dir).unwrap();
            names
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| is_temp_name(name) && !name.starts_with(".link"))
                .count()
        };
        assert_eq!(temporary(), 2);
        drop(tmp);
        assert_eq!(temporary(), 1);
        in_use.persist().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"in use");
        assert_eq!(temporary(), 0);
        // Persisting closed the handle, which released the lock.
        assert!(File::open(&dest).unwrap().try_lock().is_ok());
    }

    #[test]
    fn a_temporary_file_in_use_is_known_by_its_name_and_its_lock() {
        let dir = temp_path("fsutil-in-use");
        fs::create_dir_all(&dir).unwrap();

        let in_use = TempFile::beside(&dir.join("key")).unwrap();
        assert!(has_temp_name(&in_use.path));
        assert!(is_temp_in_use(&in_use.path));
        // Again: probing didn't take the lock from its holder.
        assert!(is_temp_in_use(&in_use.path));

        let leftover = dir.join(".key.paddy-4242-7");
        fs::write(&leftover, b"left").unwrap();
        assert!(has_temp_name(&leftover));
        assert!(!is_temp_in_use(&leftover));
        assert!(File::open(&leftover).unwrap().try_lock().is_ok());

        // Locked but without a temp name, like a key that a run is using.
        let key = dir.join("key");
        fs::write(&key, b"key").unwrap();
        let using = File::open(&key).unwrap();
        using.lock().unwrap();
        assert!(!has_temp_name(&key));
        assert!(!is_temp_in_use(&key));

        assert!(!is_temp_in_use(&dir.join(".key.paddy-4242-8")));
        let named_dir = dir.join(".key.paddy-4242-9");
        fs::create_dir(&named_dir).unwrap();
        assert!(!is_temp_in_use(&named_dir));

        let path = in_use.path.clone();
        drop(in_use);
        assert!(!is_temp_in_use(&path));
    }

    #[test]
    fn a_file_is_only_locked_where_it_still_is_and_by_one_run() {
        let dir = temp_path("fsutil-lock");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("file");
        fs::write(&path, b"").unwrap();
        let open = || OpenOptions::new().write(true).open(&path).unwrap();

        // Two handles stand in for two runs.
        let (ours, theirs) = (open(), open());
        assert!(lock_in_place(&theirs, &path).unwrap());
        assert!(!lock_in_place(&ours, &path).unwrap());
        // The lock is free again, but the file is gone from `path`.
        fs::remove_file(&path).unwrap();
        drop(theirs);
        assert!(!lock_in_place(&ours, &path).unwrap());
    }

    #[test]
    fn a_new_file_is_waited_for_and_had_if_it_is_still_there() {
        use std::time::Duration;

        let dir = temp_path("fsutil-lock-new");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("file");
        let open = || OpenOptions::new().write(true).open(&path).unwrap();
        // What `lock_new` returns once a run that holds the lock has called
        // `other` and unlocked.
        let after = |other: &dyn Fn()| {
            fs::write(&path, b"").unwrap();
            let (ours, theirs) = (open(), open());
            theirs.lock().unwrap();
            let waiting = std::thread::spawn({
                let path = path.clone();
                move || lock_new(&ours, &path)
            });
            std::thread::sleep(Duration::from_millis(200));
            assert!(!waiting.is_finished(), "a locked file was not waited for");
            other();
            drop(theirs);
            waiting.join().unwrap()
        };
        assert!(after(&|| {}), "only looked at");
        assert!(!after(&|| fs::remove_file(&path).unwrap()), "destroyed");
        fs::write(&path, b"").unwrap();
        assert!(lock_new(&open(), &path));
    }

    /// Races each run's create-then-lock window against the leftover cleanup
    /// of the others (see [`lock_new`]).
    #[test]
    fn runs_that_make_temporary_files_at_once_each_have_their_own() {
        use std::sync::{Arc, Barrier};

        let dir = temp_path("fsutil-at-once");
        fs::create_dir_all(&dir).unwrap();
        for round in 0..40 {
            let barrier = Arc::new(Barrier::new(6));
            let runs: Vec<_> = (0..6u8)
                .map(|run| {
                    let (dir, barrier) = (dir.to_path_buf(), Arc::clone(&barrier));
                    std::thread::spawn(move || {
                        barrier.wait();
                        let mut tmp = TempFile::beside(&dir.join(format!("key{run}"))).unwrap();
                        tmp.file().write_all(&[run; 100]).unwrap();
                        assert_eq!(contents(&mut tmp), [run; 100]);
                        let path = tmp.path.clone();
                        assert!(is_still_at(tmp.file(), &path));
                    })
                })
                .collect();
            for run in runs {
                run.join().unwrap();
            }
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "round {round}");
        }
    }

    #[test]
    fn a_file_that_is_put_in_place_replaces_nothing() {
        use std::sync::{Arc, Barrier};

        let dir = temp_path("fsutil-place");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("key");
        for round in 0..40 {
            let barrier = Arc::new(Barrier::new(2));
            let runs: Vec<_> = [b"first", b"other"]
                .into_iter()
                .map(|key| {
                    let (dest, barrier) = (dest.clone(), Arc::clone(&barrier));
                    std::thread::spawn(move || {
                        let mut tmp = TempFile::beside(&dest).unwrap();
                        tmp.file().write_all(key).unwrap();
                        barrier.wait();
                        tmp.persist().map(|()| key)
                    })
                })
                .collect();
            let results: Vec<_> = runs.into_iter().map(|run| run.join().unwrap()).collect();
            let placed: Vec<_> = results.iter().flatten().collect();
            assert_eq!(placed.len(), 1, "round {round}");
            assert_eq!(fs::read(&dest).unwrap(), **placed[0], "round {round}");
            let refused = results.iter().find_map(|result| result.as_ref().err());
            let refused = refused.unwrap().to_string();
            assert!(refused.contains("refusing to overwrite"), "{refused}");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "round {round}");
            assert!(is_only_at(&File::open(&dest).unwrap(), &dest));
            fs::remove_file(&dest).unwrap();
        }
    }

    #[test]
    fn a_name_is_only_taken_if_nothing_has_it() {
        use std::sync::{Arc, Barrier};

        type Way = fn(&Path, &Path) -> io::Result<()>;
        let ways: [(&str, Way); 2] = [("link", move_to_new), ("claim", claim_and_move)];
        for (name, way) in ways {
            let dir = temp_path(&format!("fsutil-name-{name}"));
            fs::create_dir_all(&dir).unwrap();
            let (from, to) = (dir.join("from"), dir.join("to"));
            let taken = |result: io::Result<()>| {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            };

            fs::write(&from, b"new").unwrap();
            way(&from, &to).unwrap();
            assert_eq!(fs::read(&to).unwrap(), b"new", "{name}");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "{name}");
            assert!(is_only_at(&File::open(&to).unwrap(), &to), "{name}");

            fs::write(&from, b"newer").unwrap();
            taken(way(&from, &to));
            assert_eq!(fs::read(&to).unwrap(), b"new", "{name}");
            assert_eq!(fs::read(&from).unwrap(), b"newer", "{name}");
            fs::remove_file(&to).unwrap();
            fs::create_dir(&to).unwrap();
            taken(way(&from, &to));
            fs::remove_dir(&to).unwrap();
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(dir.join("nowhere"), &to).unwrap();
                taken(way(&from, &to));
                assert!(fs::symlink_metadata(&to).unwrap().file_type().is_symlink());
                assert!(!dir.join("nowhere").exists(), "{name}");
                fs::remove_file(&to).unwrap();
            }
            assert_eq!(fs::read(&from).unwrap(), b"newer", "{name}");
            fs::remove_file(&from).unwrap();

            for round in 0..300 {
                let barrier = Arc::new(Barrier::new(4));
                let runs: Vec<_> = (0..4u8)
                    .map(|run| {
                        let from = dir.join(format!("from{run}"));
                        fs::write(&from, [run]).unwrap();
                        let (to, barrier) = (to.clone(), Arc::clone(&barrier));
                        std::thread::spawn(move || {
                            barrier.wait();
                            way(&from, &to).map(|()| run)
                        })
                    })
                    .collect();
                let results: Vec<_> = runs.into_iter().map(|run| run.join().unwrap()).collect();
                let placed: Vec<u8> = results.iter().flatten().copied().collect();
                assert_eq!(placed.len(), 1, "{name}, round {round}");
                assert_eq!(fs::read(&to).unwrap(), placed, "{name}, round {round}");
                for run in 0..4u8 {
                    let from = dir.join(format!("from{run}"));
                    if run == placed[0] {
                        assert!(!from.exists(), "{name}, round {round}");
                    } else {
                        assert_eq!(fs::read(&from).unwrap(), [run], "{name}, round {round}");
                        assert!(
                            results[usize::from(run)]
                                .as_ref()
                                .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists),
                            "{name}, round {round}"
                        );
                        fs::remove_file(&from).unwrap();
                    }
                }
                fs::remove_file(&to).unwrap();
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_that_leads_nowhere_is_not_replaced() {
        let dir = temp_path("fsutil-nowhere");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("key");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dest).unwrap();
        assert!(!dest.exists());
        let err = ensure_absent(&dest).unwrap_err().to_string();
        assert!(err.contains("refusing to overwrite"), "{err}");

        let mut tmp = TempFile::beside(&dest).unwrap();
        tmp.file().write_all(b"key").unwrap();
        let err = tmp.persist().unwrap_err().to_string();
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert!(
            fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!dir.join("nowhere").exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn a_leftover_name_of_a_file_that_is_in_place_is_all_that_goes() {
        let dir = temp_path("fsutil-in-place");
        fs::create_dir_all(&dir).unwrap();
        let files = || fs::read_dir(&dir).unwrap().count();
        let dest = dir.join("key");
        fs::write(&dest, b"a whole key").unwrap();
        let leftover = dir.join(".key.paddy-4242-7");
        let in_place = || {
            assert_eq!(fs::read(&dest).unwrap(), b"a whole key");
            is_only_at(&File::open(&dest).unwrap(), &dest)
        };

        fs::hard_link(&dest, &leftover).unwrap();
        assert!(is_in_place(&File::open(&leftover).unwrap(), &leftover));
        assert!(!in_place());
        // Locked, as while its run is between the link and the unlink: left
        // for that run to remove.
        let using = File::open(&leftover).unwrap();
        using.lock().unwrap();
        assert_eq!(destroy_if_leftover(&leftover).unwrap(), None);
        assert!(leftover.exists());
        drop(using);
        // `None`, not a size: the name is removed, but nothing is destroyed.
        assert_eq!(destroy_if_leftover(&leftover).unwrap(), None);
        assert!(!leftover.exists() && in_place());
        assert_eq!(files(), 1);

        // The cleanup in `TempFile::beside` does the same.
        fs::hard_link(&dest, &leftover).unwrap();
        drop(TempFile::beside(&dir.join("another")).unwrap());
        assert!(!leftover.exists() && in_place());
        assert_eq!(files(), 1);

        // A temp name for any file but its own destination is still an error.
        let other = dir.join("other");
        fs::write(&other, b"not the key").unwrap();
        fs::hard_link(&other, &leftover).unwrap();
        assert!(!is_in_place(&File::open(&leftover).unwrap(), &leftover));
        let err = destroy_if_leftover(&leftover).unwrap_err().to_string();
        assert!(err.contains("another name"), "{err}");
        assert_eq!(fs::read(&other).unwrap(), b"not the key");
        assert!(leftover.exists() && in_place());
        // A symlink at the destination doesn't count as in place.
        #[cfg(unix)]
        {
            fs::remove_file(&leftover).unwrap();
            fs::rename(&dest, &leftover).unwrap();
            std::os::unix::fs::symlink(&leftover, &dest).unwrap();
            assert!(!is_in_place(&File::open(&leftover).unwrap(), &leftover));
        }
    }

    #[test]
    fn a_link_to_another_file_is_not_a_leftover() {
        let dir = temp_path("fsutil-links");
        let elsewhere = temp_path("fsutil-links-elsewhere");
        for dir in [&dir, &elsewhere] {
            fs::create_dir_all(dir).unwrap();
        }
        let files = || fs::read_dir(&dir).unwrap().count();
        let target = elsewhere.join("precious");
        fs::write(&target, b"not a key").unwrap();

        // Creating a symlink takes a privilege on Windows, so only the hard
        // link is tested there.
        let hard = dir.join(".key.paddy-4242-1");
        let soft = dir.join(".key.paddy-4242-2");
        fs::hard_link(&target, &hard).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &soft).unwrap();
        let links = if cfg!(unix) {
            vec![&hard, &soft]
        } else {
            vec![&hard]
        };

        let err = destroy_if_leftover(&hard).unwrap_err().to_string();
        assert!(err.contains("another name"), "{err}");
        assert_eq!(destroy_if_leftover(&soft).unwrap(), None);
        // The cleanup in `TempFile::beside` must spare them too.
        drop(TempFile::beside(&dir.join("key")).unwrap());

        assert_eq!(fs::read(&target).unwrap(), b"not a key");
        for link in &links {
            assert!(fs::symlink_metadata(link).is_ok());
        }
        assert_eq!(files(), links.len());

        // Once `hard` is its only name, the file is a leftover like any other.
        if cfg!(unix) {
            fs::remove_file(&soft).unwrap();
        }
        fs::remove_file(&target).unwrap();
        assert_eq!(destroy_if_leftover(&hard).unwrap(), Some(9));
        assert_eq!(files(), 0);
    }

    #[test]
    fn a_discarded_temporary_file_is_overwritten_first() {
        let dir = temp_path("fsutil-zero");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("key");
        // More than one of `zero_range`'s buffers, and not a whole number of
        // them.
        let key = vec![0xA5u8; (2 << 20) + 12_345];
        // What the file holds after `discard`. A hard link keeps the contents
        // readable after the unlink.
        let left_by = |discard: &dyn Fn(TempFile)| {
            let mut tmp = TempFile::beside(&dest).unwrap();
            tmp.file().write_all(&key).unwrap();
            let link = dir.join("link");
            fs::hard_link(&tmp.path, &link).unwrap();
            let hidden = tmp.path.clone();
            discard(tmp);
            assert!(!hidden.exists());
            let left = fs::read(&link).unwrap();
            fs::remove_file(&link).unwrap();
            left
        };
        let zeros = vec![0u8; key.len()];

        assert_eq!(left_by(&|tmp| drop(tmp)), zeros, "dropped");
        assert_eq!(left_by(&|tmp| tmp.destroy().unwrap()), zeros, "destroyed");
        fs::write(&dest, b"taken").unwrap();
        let refused = |tmp: TempFile| assert!(tmp.persist().is_err());
        assert_eq!(left_by(&refused), zeros, "refused");
        assert_eq!(fs::read(&dest).unwrap(), b"taken");

        let kept = |tmp: TempFile| tmp.replace().unwrap();
        assert_eq!(left_by(&kept), key, "persisted");
        assert_eq!(fs::read(&dest).unwrap(), key);
    }
}
