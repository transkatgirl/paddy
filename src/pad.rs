//! Key files: opening and locking them, counting what is left of them, and
//! destroying them. A message's pad is read and erased by `paddy_core`, in
//! the file that a [`KeyFile`] holds open.

use crate::fsutil::{announce_overwrite, is_same_file, lock, sync_parent, zero_range};
use crate::ui;
use crate::units::format_size;
use anyhow::{Context, Result, anyhow, bail};
use paddy_core::{MAC_KEY_LEN, Pad, is_erased, usable_cells};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub use paddy_core::{CELL_LEN, MAX_PAD_LEN as MAX_KEY_LEN};

/// Byte offset of the cell boundary numbered `cell`: where that cell starts.
///
/// `keys.toml`, the offset in a message and everything in between count
/// cells. Byte offsets appear only in key file I/O, at `--offset`, and in
/// program output.
pub use paddy_core::start_of as cell_offset;

pub fn key_size(path: &Path) -> Result<u64> {
    Ok(std::fs::metadata(path)
        .with_context(|| format!("could not read key {}", path.display()))?
        .len())
}

/// Errors if a key of `size` bytes is smaller than one cell, which is the
/// least that a message uses, or larger than [`MAX_KEY_LEN`]. For a key that
/// is being added.
pub fn check_usable_size(size: u64) -> Result<()> {
    if size < CELL_LEN as u64 {
        bail!(
            "a key of {size} bytes is too small: the smallest is {CELL_LEN} bytes, enough for \
             one message"
        );
    }
    if size > MAX_KEY_LEN {
        bail!(
            "a key of {size} bytes ({}) is too large: the largest is {MAX_KEY_LEN} bytes ({})",
            format_size(size),
            format_size(MAX_KEY_LEN)
        );
    }
    Ok(())
}

/// How much of a key of `size` bytes messages can use: its whole cells, up
/// to [`MAX_KEY_LEN`]. A partial cell at the end is never used.
pub fn usable_size(size: u64) -> u64 {
    cell_offset(usable_cells(size))
}

/// A cell that a message needs has been destroyed: how
/// `paddy_core::Error::Erased` is put.
pub fn erased_at(cell: u32) -> String {
    let offset = cell_offset(cell);
    format!("the pad at offset {offset} is erased (all zeros)")
}

/// The key ends before a message placed in it would (see
/// [`KeyFile::no_room`]).
#[derive(Debug, PartialEq, Eq)]
pub struct NoRoom {
    /// The cell that the message would start at.
    pub cell: u32,
    /// The number of cells that the message needs.
    pub needed: u64,
    /// The number of whole cells that the key has from `cell` on. `None` if
    /// the key ends before `cell` starts.
    pub remaining: Option<u32>,
    key_size: u64,
}

impl fmt::Display for NoRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let offset = cell_offset(self.cell);
        let Some(remaining) = self.remaining.map(cell_offset) else {
            return write!(
                f,
                "offset {offset} is past the end of the key ({} bytes, {})",
                self.key_size,
                format_size(self.key_size)
            );
        };
        let needed = self.needed.saturating_mul(CELL_LEN as u64);
        write!(
            f,
            "message needs {needed} bytes of pad ({}), but the key has only {remaining} bytes \
             ({}) left at offset {offset}",
            format_size(needed),
            format_size(remaining),
        )
    }
}

impl std::error::Error for NoRoom {}

/// An open key file. All access to a message's pad goes through this, as
/// does copying a key ([`crate::transfer::export_key`]).
///
/// Locked for as long as it is open (see [`lock`]), so that processes given
/// the same key file take turns. A message's pad is read and only later
/// destroyed: without the lock, another process could read the same pad in
/// between and use it too. (A stored key is also guarded by its contact's
/// lock. A key file given by path has only this one.) Copying a key and
/// [`destroy_key`] take the lock too, so neither finds a message's pad half
/// destroyed, or has the key change under it.
///
/// A lock isn't advisory everywhere (see `fsutil::TempFile`), so the key is
/// only read and written through the handle that holds the lock.
pub struct KeyFile {
    /// The key as `paddy_core` encrypts and decrypts with it: its file,
    /// which is the handle that holds the lock (and what a copy of the whole
    /// key is read from, see [`crate::transfer::export_key`]), and the cell
    /// where the next message goes, which is 0 until it is set.
    pub pad: Pad,
    path: PathBuf,
    size: u64,
}

impl KeyFile {
    /// Opens the key at `path` for encrypting or decrypting a message, and
    /// locks it, waiting for any other process that holds the lock.
    ///
    /// Errors if the key can't be written to: a message's pad has to be
    /// destroyed after use, so this fails before any pad is used.
    pub fn open(path: &Path) -> Result<KeyFile> {
        let writable = OpenOptions::new().read(true).write(true).open(path);
        let file = writable.with_context(|| {
            format!(
                "could not open key {} for writing, to erase the pad that this message uses",
                path.display()
            )
        })?;
        KeyFile::locked(file, path)
    }

    /// Opens and locks the key at `path` read-only, for copying it (see
    /// [`crate::transfer::export_key`]).
    pub fn open_read_only(path: &Path) -> Result<KeyFile> {
        let file =
            File::open(path).with_context(|| format!("could not open key {}", path.display()))?;
        KeyFile::locked(file, path)
    }

    fn locked(file: File, path: &Path) -> Result<KeyFile> {
        lock(&file).with_context(|| format!("could not lock key {}", path.display()))?;
        let size = file
            .metadata()
            .with_context(|| format!("could not read key {}", path.display()))?
            .len();
        Ok(KeyFile {
            pad: Pad { file, offset: 0 },
            path: path.to_path_buf(),
            size,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `file`, which was opened at `path`, is this key's file, under
    /// this name or another. For detecting output that would replace the key.
    pub fn is_file(&self, file: &File, path: &Path) -> bool {
        is_same_file(&self.pad.file, &self.path, file, path)
    }

    /// How `paddy_core::Error::NoRoom` is put for this key, from the fields
    /// of the error.
    pub fn no_room(&self, cell: u32, cells: u64, pad_cells: u32) -> NoRoom {
        NoRoom {
            cell,
            needed: cells,
            remaining: pad_cells.checked_sub(cell),
            key_size: self.size,
        }
    }

    /// Every whole cell of the key other than `origin`, which may be past
    /// the end of the key.
    ///
    /// The nearest to `origin` come first: the one before it, the one after
    /// it, the second before it, and so on. When one side runs out, the rest
    /// of the other follows.
    pub fn cells_around(&self, origin: u32) -> impl Iterator<Item = u32> + use<> {
        let count = usable_cells(self.size);
        let mut before = (0..origin.min(count)).rev();
        let mut after = origin.saturating_add(1).min(count)..count;
        let mut backwards = false;
        std::iter::from_fn(move || {
            backwards = !backwards;
            if backwards {
                before.next().or_else(|| after.next())
            } else {
                after.next().or_else(|| before.next())
            }
        })
    }

    /// Whether `cell`, one of the key's whole cells, is erased. Only its MAC
    /// bytes are read, and nothing is changed (see
    /// `paddy_core::Pad::is_erased`).
    pub fn is_erased(&mut self, cell: u32) -> Result<bool> {
        self.pad.is_erased(cell).map_err(|error| match error {
            paddy_core::Error::Pad(e) => {
                anyhow!(e).context(format!("could not read key {}", self.path.display()))
            }
            other => anyhow!(other),
        })
    }

    /// The first cell from `start` on that hasn't been erased, if there is
    /// one: where the key's unused pad goes on.
    pub fn first_intact_cell(&mut self, start: u32) -> Result<Option<u32>> {
        self.find_cell(start, |erased| !erased)
    }

    /// The number of destroyed cells among the key's whole cells, which are
    /// the ones that messages use (see [`usable_size`]).
    pub fn destroyed_cells(&mut self) -> Result<u64> {
        let mut destroyed = 0;
        self.find_cell(0, |erased| {
            destroyed += u64::from(erased);
            false
        })?;
        Ok(destroyed)
    }

    /// The first of the key's whole cells from `start` on that is `wanted`,
    /// which is told whether each cell in turn is erased. Reads no further
    /// than that cell.
    fn find_cell(
        &mut self,
        start: u32,
        mut wanted: impl FnMut(bool) -> bool,
    ) -> Result<Option<u32>> {
        const BATCH: u32 = 1024;
        let end = usable_cells(self.size);
        let key = &mut self.pad.file;
        let mut buf = vec![0u8; end.saturating_sub(start).min(BATCH) as usize * CELL_LEN];
        let found = (|| -> io::Result<Option<u32>> {
            key.seek(SeekFrom::Start(cell_offset(start)))?;
            for at in (start..end).step_by(BATCH as usize) {
                let batch = (end - at).min(BATCH);
                let cells = &mut buf[..batch as usize * CELL_LEN];
                key.read_exact(cells)?;
                let (cells, _) = cells.as_chunks::<CELL_LEN>();
                for (number, cell) in (at..end).zip(cells) {
                    if wanted(is_erased(cell)) {
                        return Ok(Some(number));
                    }
                }
            }
            Ok(None)
        })();
        found.with_context(|| format!("could not read key {}", self.path.display()))
    }
}

/// Zeroes a whole key, then deletes the file.
///
/// Unused pad is as sensitive as used pad: a sending key lets its holder
/// forge messages that the receiver will accept, and a receiving key lets
/// them read whatever is sent with it afterwards.
///
/// The MAC bytes of every cell go first, as when `paddy_core` erases a
/// message's pad, so that an interruption leaves a key with some cells
/// erased rather than cells that still authenticate messages but encrypt
/// with zeros. The file is overwritten in place: what the storage does with
/// the old blocks (wear levelling, snapshots, backups) is out of reach.
///
/// The key is locked while it is overwritten (see [`KeyFile`]), so a process
/// that is using it finishes with its message's pad first.
///
/// A symbolic link is deleted without touching its target, with a warning.
pub fn destroy_key(path: &Path) -> Result<()> {
    let is_link = std::fs::symlink_metadata(path)
        .with_context(|| format!("could not read key {}", path.display()))?
        .file_type()
        .is_symlink();
    if !is_link {
        // Write-only, so not a `KeyFile`: a key needn't be readable to be
        // destroyed.
        let mut key = OpenOptions::new().write(true).open(path).with_context(|| {
            format!(
                "could not open key {} for writing, to erase it",
                path.display()
            )
        })?;
        (|| -> Result<()> {
            // A process that is waiting for this lock finds zeros when it
            // gets it.
            lock(&key).context("it could not be locked")?;
            let size = key.metadata()?.len();
            announce_overwrite(path, size);
            destroy_cells(&mut key, size)
        })()
        .with_context(|| format!("could not erase key {}", path.display()))?;
    }
    std::fs::remove_file(path).with_context(|| format!("could not delete {}", path.display()))?;
    sync_parent(path);
    if is_link {
        ui::warn(format!(
            "{} was a symbolic link: the link was deleted, but the key that it pointed to \
             was not erased",
            path.display()
        ));
    }
    Ok(())
}

/// Zeroes a key of `size` bytes, the MAC bytes of every cell first, and
/// syncs. The key needn't end on a cell boundary.
fn destroy_cells(key: &mut File, size: u64) -> Result<()> {
    let zeros = [0u8; MAC_KEY_LEN];
    let mut cell = 0;
    while cell < size {
        let n = (size - cell).min(MAC_KEY_LEN as u64) as usize;
        key.seek(SeekFrom::Start(cell))?;
        key.write_all(&zeros[..n])?;
        cell += CELL_LEN as u64;
    }
    key.sync_data()?;
    zero_range(key, 0, size)?;
    key.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TempPath, random_file, temp_path};
    use std::ops::Range;

    fn open(path: &Path) -> KeyFile {
        KeyFile::open(path).unwrap()
    }

    /// A key of `cells` cells plus a partial one.
    fn temp_key(test: &str, cells: usize) -> (TempPath, Vec<u8>) {
        random_file(&format!("pad-{test}"), cells * CELL_LEN + 100)
    }

    /// Zeroes `cells` of `key`, as a message that used them leaves them.
    fn spend(key: &mut KeyFile, cells: Range<u32>) {
        let (start, end) = (cell_offset(cells.start), cell_offset(cells.end));
        zero_range(&mut key.pad.file, start, end).unwrap();
    }

    #[test]
    fn only_whole_cells_are_left_for_a_message() {
        let (path, _) = temp_key("remaining", 3);
        let key = open(&path);
        assert_eq!(key.size, cell_offset(3) + 100);
        assert_eq!(usable_size(key.size), cell_offset(3));
        assert_eq!(usable_size(cell_offset(1) - 1), 0);
        assert_eq!(usable_size(cell_offset(1)), cell_offset(1));
        assert_eq!((cell_offset(3), cell_offset(5)), (3072, 5120));

        let short = key.no_room(2, 2, 3);
        assert_eq!((short.cell, short.needed, short.remaining), (2, 2, Some(1)));
        assert_eq!(
            short.to_string(),
            "message needs 2048 bytes of pad (2.04 kB), but the key has only 1024 bytes \
             (1.02 kB) left at offset 2048"
        );
        // Cell 3 is the partial one that the key ends in.
        let short = key.no_room(3, 1, 3);
        assert_eq!((short.needed, short.remaining), (1, Some(0)));
        // Cell 4 starts past the end of the key.
        let past = key.no_room(4, 1, 3);
        assert_eq!((past.cell, past.needed, past.remaining), (4, 1, None));
        assert_eq!(
            past.to_string(),
            "offset 4096 is past the end of the key (3172 bytes, 3.17 kB)"
        );
        assert_eq!(erased_at(2), "the pad at offset 2048 is erased (all zeros)");
    }

    #[test]
    fn a_key_is_one_cell_at_least_and_what_an_offset_can_reach_at_most() {
        assert!(check_usable_size(cell_offset(1)).is_ok());
        let err = check_usable_size(cell_offset(1) - 1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("too small"), "{err}");

        assert_eq!(MAX_KEY_LEN, cell_offset(u32::MAX));
        assert!(check_usable_size(MAX_KEY_LEN).is_ok());
        let err = check_usable_size(MAX_KEY_LEN + 1).unwrap_err().to_string();
        assert!(
            err.contains("too large") && err.contains("largest is 4398046510080 bytes (4.39 TB)"),
            "{err}"
        );
        assert_eq!(usable_size(MAX_KEY_LEN), MAX_KEY_LEN);
        assert_eq!(usable_size(MAX_KEY_LEN + cell_offset(5)), MAX_KEY_LEN);
        assert_eq!(usable_size(u64::MAX), MAX_KEY_LEN);
    }

    #[test]
    fn an_open_key_is_locked_until_it_is_closed() {
        use std::fs::TryLockError;
        use std::time::Duration;

        let (path, _) = temp_key("locked", 2);
        let other = File::open(&path).unwrap();
        let key = open(&path);
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
        drop(key);
        other.try_lock().unwrap();

        // `other` holds the lock now, so opening the key waits for it.
        let waiting = std::thread::spawn({
            let path = path.to_path_buf();
            move || open(&path).destroyed_cells().unwrap()
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waiting.is_finished(), "a locked key was opened");
        drop(other);
        assert_eq!(waiting.join().unwrap(), 0);
    }

    #[test]
    fn copying_and_destroying_a_key_wait_for_whoever_has_it_open() {
        use crate::transfer::export_key;
        use std::time::Duration;

        // A directory of its own: an export destroys the temporary files
        // that it finds beside its destination.
        let dir = temp_path("pad-waited-for");
        std::fs::create_dir_all(&dir).unwrap();
        let (path, copy) = (dir.join("key"), dir.join("copy"));
        let mut pad = vec![0u8; 3 * CELL_LEN + 100];
        getrandom::fill(&mut pad).unwrap();
        std::fs::write(&path, &pad).unwrap();
        let wait = || std::thread::sleep(Duration::from_millis(200));

        let mut key = open(&path);
        let exporting = std::thread::spawn({
            let (path, copy) = (path.clone(), copy.clone());
            move || export_key(&path, &copy, false, false).unwrap()
        });
        wait();
        assert!(!exporting.is_finished(), "a locked key was copied");
        assert!(!copy.exists());
        spend(&mut key, 1..2);
        drop(key);
        // The export waited: it counted the destroyed cell, and copied the
        // key as it was left.
        assert_eq!(exporting.join().unwrap(), 1);
        let after = std::fs::read(&path).unwrap();
        assert!(after[CELL_LEN..2 * CELL_LEN].iter().all(|&b| b == 0));
        assert_eq!(std::fs::read(&copy).unwrap(), after);
        // The export didn't leave the key locked.
        drop(open(&path));

        let key = open(&path);
        let destroying = std::thread::spawn({
            let path = path.clone();
            move || destroy_key(&path).unwrap()
        });
        wait();
        assert!(!destroying.is_finished(), "a locked key was destroyed");
        assert_eq!(std::fs::read(&path).unwrap(), after);
        drop(key);
        destroying.join().unwrap();
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_key_that_cannot_be_written_to_is_only_opened_to_be_copied() {
        use std::os::unix::fs::PermissionsExt;

        let (path, pad) = temp_key("read-only", 3);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        // Permissions don't stop root.
        let Err(why) = OpenOptions::new().write(true).open(&path) else {
            return;
        };
        let refused = KeyFile::open(&path).err().expect("the key was opened");
        let err = format!("{refused:#}");
        assert!(
            err.contains("to erase the pad") && err.ends_with(&why.to_string()),
            "{err}"
        );

        let mut key = KeyFile::open_read_only(&path).unwrap();
        assert!(matches!(
            File::open(&path).unwrap().try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        assert_eq!(key.destroyed_cells().unwrap(), 0);
        key.pad.file.rewind().unwrap();
        let mut copy = Vec::new();
        key.pad.file.read_to_end(&mut copy).unwrap();
        assert_eq!(copy, pad);
    }

    #[test]
    fn unused_pad_goes_on_at_the_first_intact_cell() {
        let (path, _) = temp_key("intact", 6);
        let mut key = open(&path);
        for start in [0, 2, 5] {
            assert_eq!(key.first_intact_cell(start).unwrap(), Some(start));
        }
        spend(&mut key, 1..4);
        for (start, first) in [(0, Some(0)), (1, Some(4)), (3, Some(4)), (5, Some(5))] {
            assert_eq!(key.first_intact_cell(start).unwrap(), first, "{start}");
        }
        // The partial cell that the key ends in is never that.
        spend(&mut key, 4..6);
        for start in [1, 6, 7, u32::MAX] {
            assert_eq!(key.first_intact_cell(start).unwrap(), None, "{start}");
        }
        assert_eq!(key.first_intact_cell(0).unwrap(), Some(0));
    }

    #[test]
    fn a_message_is_looked_for_nearest_first_in_both_directions() {
        let (path, _) = temp_key("starts", 6);
        let key = open(&path);
        let around = |origin: u32| -> Vec<u32> { key.cells_around(origin).collect() };
        assert_eq!(around(2), [1, 3, 0, 4, 5]);
        assert_eq!(around(3), [2, 4, 1, 5, 0]);
        assert_eq!(around(0), [1, 2, 3, 4, 5]);
        assert_eq!(around(5), [4, 3, 2, 1, 0]);
        // An origin at the end of the key, or far past it.
        assert_eq!(around(6), [5, 4, 3, 2, 1, 0]);
        assert_eq!(around(u32::MAX), [5, 4, 3, 2, 1, 0]);

        // A key smaller than a cell. (The key is closed first: an open one is
        // locked.)
        drop(key);
        std::fs::write(&path, [1u8; CELL_LEN - 1]).unwrap();
        let small = open(&path);
        assert_eq!(small.cells_around(0).count(), 0);
        assert_eq!(small.cells_around(1).count(), 0);
    }

    #[test]
    fn destroyed_cells_are_counted_in_a_whole_key() {
        let (path, _) = temp_key("copied", 6);
        let destroyed = || open(&path).destroyed_cells().unwrap();
        assert_eq!(destroyed(), 0);

        spend(&mut open(&path), 1..4);
        assert_eq!(destroyed(), 3);

        // A cell that has only lost its MAC bytes counts. The partial cell at
        // the end doesn't, whatever it holds.
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[5 * CELL_LEN..5 * CELL_LEN + MAC_KEY_LEN].fill(0);
        bytes[6 * CELL_LEN..].fill(0);
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(destroyed(), 4);

        // After counting, the same handle can be rewound and read in full, as
        // an export does.
        let mut key = open(&path);
        assert_eq!(key.destroyed_cells().unwrap(), 4);
        key.pad.file.rewind().unwrap();
        let mut copy = Vec::new();
        key.pad.file.read_to_end(&mut copy).unwrap();
        assert_eq!(copy, bytes);
        drop(key);

        for (contents, cells) in [
            (vec![0u8; 3 * CELL_LEN], 3),
            (vec![0u8; CELL_LEN - 1], 0),
            (Vec::new(), 0),
        ] {
            std::fs::write(&path, contents).unwrap();
            assert_eq!(destroyed(), cells);
        }
    }

    #[test]
    fn destroying_a_key_overwrites_all_of_it() {
        // Keys ending on a cell boundary, inside MAC bytes, and past them.
        for extra in [0, 20, 100] {
            let (path, pad) = temp_key("whole", 3);
            let len = 3 * CELL_LEN + extra;
            std::fs::write(&path, &pad[..len]).unwrap();
            // A hard link keeps the contents observable after the unlink.
            let other = temp_path("pad-whole-link");
            std::fs::hard_link(&path, &other).unwrap();

            destroy_key(&path).unwrap();
            assert!(!path.exists());
            assert_eq!(std::fs::read(&other).unwrap(), vec![0u8; len]);
        }
        assert!(destroy_key(Path::new("/nonexistent/key")).is_err());
    }
}
