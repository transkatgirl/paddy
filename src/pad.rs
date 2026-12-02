//! Key files: reading pad material from them, and destroying it after use.

use crate::fsutil::{announce_overwrite, is_same_file, lock, sync_parent, zero_range};
use crate::mac;
use crate::message::{CELL_BODY, CELL_LEN, MAX_KEY_LEN, Span, cell_offset};
use crate::ui;
use crate::units::format_size;
use anyhow::{Context, Result, bail};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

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

/// [`usable_size`] in cells.
fn usable_cells(size: u64) -> u32 {
    u32::try_from(size / CELL_LEN as u64).unwrap_or(u32::MAX)
}

pub struct MessagePad {
    /// The MAC bytes of the message's first cell.
    pub mac_key: [u8; mac::KEY_LEN],
    /// Encryption bytes of the message's cells, in order: one per body byte.
    pub body: Vec<u8>,
}

/// A cell that a message needs has been destroyed (see
/// [`KeyFile::destroy_message_pad`]).
#[derive(Debug, PartialEq, Eq)]
pub struct Destroyed {
    pub cell: u32,
}

impl fmt::Display for Destroyed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the pad at offset {} is erased (all zeros)",
            cell_offset(self.cell)
        )
    }
}

/// The key ends before a message placed in it would (see
/// [`KeyFile::room_for`]).
#[derive(Debug, PartialEq, Eq)]
pub struct NoRoom {
    /// The cell that the message would start at.
    pub cell: u32,
    /// The number of cells that the message needs.
    pub needed: u32,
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
        let needed = cell_offset(self.needed);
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
    file: File,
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
            file,
            path: path.to_path_buf(),
            size,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The handle that holds the lock, for copying the whole key (see
    /// [`crate::transfer::export_key`]). Not for a message's pad: see
    /// [`KeyFile::read_message_pad`].
    pub fn file(&mut self) -> &mut File {
        &mut self.file
    }

    /// Whether `file`, which was opened at `path`, is this key's file, under
    /// this name or another. For detecting output that would replace the key.
    pub fn is_file(&self, file: &File, path: &Path) -> bool {
        is_same_file(&self.file, &self.path, file, path)
    }

    /// Errors unless all the cells of `span` are whole cells of the key.
    ///
    /// Everything here that reads or destroys a message's pad checks this
    /// itself. A caller checks it first to tell a message that the key has
    /// no room for from a key that can't be read.
    pub fn room_for(&self, span: Span) -> Result<(), NoRoom> {
        let cells = usable_cells(self.size);
        if span.end_cell() <= cells {
            return Ok(());
        }
        let starts_in_key = span.offset() <= self.size;
        Err(NoRoom {
            cell: span.cell(),
            needed: span.cells(),
            remaining: starts_in_key.then(|| cells.saturating_sub(span.cell())),
            key_size: self.size,
        })
    }

    /// Reads the pad of the message that uses `span`. The inner `Err` is the
    /// first destroyed cell of `span` (see [`is_destroyed`]), if it has one.
    ///
    /// This is the only way encryption bytes reach the message code, which
    /// keeps each pad byte to one role: a [`Span`] starts on a cell boundary,
    /// the MAC key is the MAC bytes there, and the body pad is encryption
    /// bytes alone. Nothing a message claims can turn an encryption byte into
    /// a MAC key or vice versa. ([`KeyFile::surviving_mac_key`] reads a MAC key
    /// by the same rule.)
    ///
    /// Destroyed pad is refused because zeros are a MAC key that anyone can
    /// compute a tag with, and a pad that encrypts nothing.
    pub fn read_message_pad(&mut self, span: Span) -> Result<Result<MessagePad, Destroyed>> {
        let cells = self.read(span, span.pad_len())?;
        if let Some(cell) = first_destroyed_cell(span, &cells) {
            return Ok(Err(Destroyed { cell }));
        }
        let body_len =
            usize::try_from(span.body_len()).context("message is too large for this platform")?;
        Ok(Ok(split_cells(cells, body_len)))
    }

    /// Destroys the pad of the message that uses `span` by zeroing its cells
    /// and syncing. Errors, with nothing written, unless the key has room for
    /// `span`.
    ///
    /// Done in three steps, each synced before the next:
    ///
    /// 1. the MAC bytes of every cell after the first,
    /// 2. the MAC bytes of the first cell,
    /// 3. everything.
    ///
    /// No encryption byte is touched until every cell has lost its MAC bytes.
    /// So wherever this is interrupted, a cell missing any encryption bytes is
    /// also missing its MAC bytes, and [`KeyFile::read_message_pad`] refuses
    /// it: a message is never decrypted with partly destroyed pad.
    ///
    /// The first cell's MAC bytes (the message's MAC key) go last so that an
    /// interrupted destruction can be completed when the message is seen
    /// again (see `decrypt`). If the MAC key survives, the message still
    /// authenticates, which justifies destroying the rest of its pad by
    /// calling this again. If it is gone, every cell is already marked
    /// destroyed: see [`KeyFile::zero_half_destroyed_cells`].
    ///
    /// The file is overwritten in place. What the storage does with the old
    /// blocks (wear levelling, snapshots, backups) is out of reach.
    pub fn destroy_message_pad(&mut self, span: Span) -> Result<()> {
        self.room_for(span)?;
        destroy_cells(&mut self.file, span.offset(), span.end())
    }

    /// Zeroes the rest of each cell in `span` that has lost its MAC bytes,
    /// leaving cells with MAC bytes untouched. Returns the number of cells
    /// zeroed.
    ///
    /// For a message whose MAC key is gone, as an interrupted
    /// [`KeyFile::destroy_message_pad`] may have left it: its later cells
    /// lost their MAC bytes before its first did, and this finishes them.
    ///
    /// [`KeyFile::read_message_pad`] already refuses a cell without MAC bytes,
    /// so this never removes usable pad, which makes it safe for a message
    /// that can't be authenticated.
    pub fn zero_half_destroyed_cells(&mut self, span: Span) -> Result<usize> {
        let cells = self.read(span, span.pad_len())?;
        let unfinished: Vec<u32> = numbered(span, &cells)
            .filter(|(_, cell)| is_destroyed(*cell) && cell[mac::KEY_LEN..].iter().any(|&b| b != 0))
            .map(|(number, _)| number)
            .collect();
        if unfinished.is_empty() {
            return Ok(0);
        }
        for &cell in &unfinished {
            let at = cell_offset(cell) + mac::KEY_LEN as u64;
            self.file.seek(SeekFrom::Start(at))?;
            self.file.write_all(&[0u8; CELL_BODY])?;
        }
        self.file.sync_all()?;
        Ok(unfinished.len())
    }

    /// The MAC key of the message that uses `span`: the MAC bytes of its
    /// first cell, which is all that is read. `None` if that cell has been
    /// destroyed.
    ///
    /// A message is authenticated with this before the rest of its pad is
    /// read (see [`KeyFile::read_message_pad`]). An interrupted destruction
    /// zeroes this key last (see [`KeyFile::destroy_message_pad`]), so a
    /// message whose pad is partly destroyed can still be authenticated,
    /// though not decrypted.
    pub fn surviving_mac_key(&mut self, span: Span) -> Result<Option<[u8; mac::KEY_LEN]>> {
        let mac_key: [u8; mac::KEY_LEN] = self
            .read(span, mac::KEY_LEN as u64)?
            .try_into()
            .expect("a MAC key was read");
        Ok((!is_destroyed(&mac_key)).then_some(mac_key))
    }

    /// Every cell other than `origin` where the key has room for a message
    /// of `cells` cells. `origin` may be past the end of the key.
    ///
    /// The nearest to `origin` come first: the one before it, the one after
    /// it, the second before it, and so on. When one side runs out, the rest
    /// of the other follows.
    ///
    /// These are only candidates: a cell there may be destroyed (see
    /// [`KeyFile::surviving_mac_key`]).
    pub fn starts_around(&self, origin: u32, cells: u64) -> impl Iterator<Item = u32> + use<> {
        // A message can start at any of the first `count` cells.
        let count = (u64::from(usable_cells(self.size)) + 1).saturating_sub(cells);
        let count = u32::try_from(count).unwrap_or(u32::MAX);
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

    /// The first intact cell in `start..end` and the number of intact cells
    /// there, or `None` if there are none. Errors if the range runs past the
    /// key's whole cells.
    pub fn intact_cells(&mut self, start: u32, end: u32) -> Result<Option<(u32, u32)>> {
        if start >= end {
            return Ok(None);
        }
        if end > usable_cells(self.size) {
            bail!("the key ends before offset {}", cell_offset(end));
        }
        intact_cells_in(&mut self.file, start, end)
            .with_context(|| format!("could not read key {}", self.path.display()))
    }

    /// The number of destroyed cells among the key's whole cells, which are
    /// the ones that messages use (see [`usable_size`]).
    pub fn destroyed_cells(&mut self) -> Result<u64> {
        let cells = usable_cells(self.size);
        let intact = self.intact_cells(0, cells)?.map_or(0, |(_, count)| count);
        Ok(u64::from(cells - intact))
    }

    /// Reads the first `len` bytes of the pad of `span`. Errors unless the
    /// key has room for `span` (see [`KeyFile::room_for`]). Private: message
    /// code must go through [`KeyFile::read_message_pad`].
    fn read(&mut self, span: Span, len: u64) -> Result<Vec<u8>> {
        self.room_for(span)?;
        let len = usize::try_from(len).context("message is too large for this platform")?;
        let mut pad = vec![0u8; len];
        self.file.seek(SeekFrom::Start(span.offset()))?;
        self.file
            .read_exact(&mut pad)
            .with_context(|| format!("could not read key {}", self.path.display()))?;
        Ok(pad)
    }
}

/// Whether a cell has been destroyed: its MAC bytes are all zero, whatever
/// the rest holds (see [`KeyFile::destroy_message_pad`]). `cell` may be just
/// the leading MAC bytes. An intact cell tests true with probability 2^-256.
fn is_destroyed(cell: &[u8]) -> bool {
    cell[..mac::KEY_LEN].iter().all(|&b| b == 0)
}

/// [`KeyFile::intact_cells`] for cells `start..end` of `key`, all of which
/// must be within it.
fn intact_cells_in(key: &mut File, start: u32, end: u32) -> io::Result<Option<(u32, u32)>> {
    const BATCH: u32 = 1024;
    key.seek(SeekFrom::Start(cell_offset(start)))?;
    let mut buf = vec![0u8; end.saturating_sub(start).min(BATCH) as usize * CELL_LEN];
    let (mut first, mut count) = (None, 0);
    let mut at = start;
    while at < end {
        let batch = (end - at).min(BATCH);
        let cells = &mut buf[..batch as usize * CELL_LEN];
        key.read_exact(cells)?;
        let (cells, _) = cells.as_chunks::<CELL_LEN>();
        for (number, cell) in (at..end).zip(cells) {
            if !is_destroyed(cell) {
                first.get_or_insert(number);
                count += 1;
            }
        }
        at += batch;
    }
    Ok(first.map(|first| (first, count)))
}

/// The cells of `span`, each with its number. `pad` is all of the span's pad.
fn numbered(span: Span, pad: &[u8]) -> impl Iterator<Item = (u32, &[u8; CELL_LEN])> {
    let (cells, _) = pad.as_chunks::<CELL_LEN>();
    (span.cell()..span.end_cell()).zip(cells)
}

fn first_destroyed_cell(span: Span, pad: &[u8]) -> Option<u32> {
    numbered(span, pad)
        .find(|(_, cell)| is_destroyed(*cell))
        .map(|(number, _)| number)
}

/// Zeroes a whole key, then deletes the file.
///
/// Unused pad is as sensitive as used pad: a sending key lets its holder
/// forge messages that the receiver will accept, and a receiving key lets
/// them read whatever is sent with it afterwards.
///
/// Uses the same steps as [`KeyFile::destroy_message_pad`], MAC bytes of
/// every cell first, so that an interruption leaves a key with some cells
/// destroyed rather than cells that still authenticate messages but encrypt
/// with zeros. The same in-place caveat applies.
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
            destroy_cells(&mut key, 0, size)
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

/// Zeroes the cells starting in `start..end`, in the steps described at
/// [`KeyFile::destroy_message_pad`], and syncs. `start` is a cell boundary;
/// `end` needn't be, as a key can end mid-cell.
fn destroy_cells(key: &mut File, start: u64, end: u64) -> Result<()> {
    let second_cell = (start + CELL_LEN as u64).min(end);
    if second_cell < end {
        zero_mac_bytes(key, second_cell, end)?;
        key.sync_data()?;
    }
    zero_mac_bytes(key, start, second_cell)?;
    key.sync_data()?;
    zero_range(key, start, end)?;
    key.sync_all()?;
    Ok(())
}

/// Zeroes the MAC bytes of every cell starting in `start..end`. `start` is a
/// cell boundary; `end` needn't be.
fn zero_mac_bytes(key: &mut File, start: u64, end: u64) -> Result<()> {
    let zeros = [0u8; mac::KEY_LEN];
    let mut cell = start;
    while cell < end {
        let n = (end - cell).min(mac::KEY_LEN as u64) as usize;
        key.seek(SeekFrom::Start(cell))?;
        key.write_all(&zeros[..n])?;
        cell += CELL_LEN as u64;
    }
    Ok(())
}

/// Splits whole cells into the first cell's MAC key and the first `body_len`
/// encryption bytes.
fn split_cells(mut cells: Vec<u8>, body_len: usize) -> MessagePad {
    let count = cells.len() / CELL_LEN;
    assert!(
        count > 0 && cells.len() == count * CELL_LEN && body_len <= count * CELL_BODY,
        "pad doesn't match the message's cells"
    );
    let mac_key = cells[..mac::KEY_LEN]
        .try_into()
        .expect("a cell holds a MAC key");
    // Compact in place: shift each cell's encryption bytes over its MAC bytes.
    for i in 0..count {
        cells.copy_within(
            i * CELL_LEN + mac::KEY_LEN..(i + 1) * CELL_LEN,
            i * CELL_BODY,
        );
    }
    cells.truncate(body_len);
    MessagePad {
        mac_key,
        body: cells,
    }
}

pub fn xor_in_place(data: &mut [u8], pad: &[u8]) {
    assert_eq!(data.len(), pad.len(), "pad length mismatch");
    for (d, p) in data.iter_mut().zip(pad) {
        *d ^= p;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TempPath, random_file, temp_path};

    /// Largest body that fits in one cell.
    const ONE_CELL: u64 = CELL_BODY as u64;

    fn span(cell: u32, body_len: u64) -> Span {
        Span::new(cell, body_len).unwrap()
    }

    fn open(path: &Path) -> KeyFile {
        KeyFile::open(path).unwrap()
    }

    /// Cells with 0xAA in their MAC bytes and the cell index in their
    /// encryption bytes.
    fn labelled_cells(count: usize) -> Vec<u8> {
        (0..count)
            .flat_map(|i| {
                let mut cell = vec![i as u8; CELL_LEN];
                cell[..mac::KEY_LEN].fill(0xAA);
                cell
            })
            .collect()
    }

    #[test]
    fn body_pad_skips_mac_bytes() {
        let body = CELL_BODY;
        for (count, body_len) in [
            (1, 0),
            (1, 1),
            (1, body),
            (2, body + 1),
            (3, 2 * body + 5),
            (3, 3 * body),
        ] {
            let pad = split_cells(labelled_cells(count), body_len);
            assert_eq!(pad.mac_key, [0xAA; 32]);
            assert_eq!(pad.body.len(), body_len);
            for (i, &b) in pad.body.iter().enumerate() {
                assert_eq!(b as usize, i / body, "body byte {i} of {body_len}");
            }
        }
    }

    /// A key of `cells` cells plus a partial one.
    fn temp_key(test: &str, cells: usize) -> (TempPath, Vec<u8>) {
        random_file(&format!("pad-{test}"), cells * CELL_LEN + 100)
    }

    #[test]
    fn only_whole_cells_are_left_for_a_message() {
        let (path, _) = temp_key("remaining", 3);
        let key = open(&path);
        assert_eq!(key.size, cell_offset(3) + 100);
        assert_eq!(usable_size(key.size), cell_offset(3));
        assert_eq!(usable_size(cell_offset(1) - 1), 0);
        assert_eq!(usable_size(cell_offset(1)), cell_offset(1));
        assert_eq!(usable_cells(key.size), 3);
        assert_eq!(usable_cells(cell_offset(1) - 1), 0);

        assert_eq!(key.room_for(span(0, 2 * ONE_CELL + 1)), Ok(()));
        assert_eq!(key.room_for(span(2, ONE_CELL)), Ok(()));
        let no_room = |cell: u32, body_len: u64| key.room_for(span(cell, body_len)).unwrap_err();
        let short = no_room(0, 3 * ONE_CELL + 1);
        assert_eq!((short.cell, short.needed, short.remaining), (0, 4, Some(3)));
        let short = no_room(2, ONE_CELL + 1);
        assert_eq!((short.cell, short.needed, short.remaining), (2, 2, Some(1)));
        assert_eq!(
            short.to_string(),
            "message needs 2048 bytes of pad (2.04 kB), but the key has only 1024 bytes \
             (1.02 kB) left at offset 2048"
        );
        // Cell 3 is the partial one that the key ends in.
        let short = no_room(3, 0);
        assert_eq!((short.needed, short.remaining), (1, Some(0)));
        // Cell 4 starts past the end of the key.
        let past = no_room(4, 0);
        assert_eq!((past.cell, past.needed, past.remaining), (4, 1, None));
        assert_eq!(
            past.to_string(),
            "offset 4096 is past the end of the key (3172 bytes, 3.17 kB)"
        );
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
        assert_eq!(usable_cells(MAX_KEY_LEN - 1), u32::MAX - 1);
        assert_eq!(usable_cells(u64::MAX), u32::MAX);
    }

    #[test]
    fn destroying_zeroes_exactly_the_message_cells() {
        let (path, pad) = temp_key("destroy", 6);
        let cell = CELL_LEN;
        let body = ONE_CELL;
        // A message in cells 1-3: one byte more than two cells hold.
        let mut key = open(&path);
        key.destroy_message_pad(span(1, 2 * body + 1)).unwrap();
        let after = std::fs::read(&path).unwrap();
        assert_eq!(after.len(), pad.len());
        assert_eq!(after[..cell], pad[..cell], "cell before");
        assert!(after[cell..4 * cell].iter().all(|&b| b == 0));
        assert_eq!(after[4 * cell..], pad[4 * cell..], "cells after");

        assert!(key.read_message_pad(span(0, body)).unwrap().is_ok());
        let later = key.read_message_pad(span(4, 2 * body)).unwrap();
        assert!(later.is_ok());
        let mut destroyed_at = |cell: u32, body_len: u64| {
            key.read_message_pad(span(cell, body_len))
                .unwrap()
                .err()
                .expect("destroyed pad must be refused")
        };
        assert_eq!(destroyed_at(1, 16).cell, 1);
        assert_eq!(destroyed_at(2, 16).cell, 2);
        assert_eq!(destroyed_at(3, 2 * body).cell, 3);
        // Starts in an intact cell and runs into a destroyed one.
        assert_eq!(destroyed_at(0, body + 1).cell, 1);
        // The error message gives the offset in bytes.
        let said = destroyed_at(2, 16).to_string();
        assert!(
            said.contains("the pad at offset 2048 is erased (all zeros)"),
            "{said}"
        );

        // Out of range: nothing is read or written.
        assert!(key.read_message_pad(span(5, body + 1)).is_err());
        assert!(key.destroy_message_pad(span(5, body + 1)).is_err());
        assert!(key.destroy_message_pad(span(6, 1)).is_err());
        assert!(key.destroy_message_pad(span(1 << 30, 1)).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), after);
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
            move || open(&path).read_message_pad(span(0, 16)).unwrap().is_ok()
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waiting.is_finished(), "a locked key was opened");
        drop(other);
        assert!(waiting.join().unwrap());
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
        let message = span(1, 16);
        assert!(key.read_message_pad(message).unwrap().is_ok());
        let exporting = std::thread::spawn({
            let (path, copy) = (path.clone(), copy.clone());
            move || export_key(&path, &copy, false, false).unwrap()
        });
        wait();
        assert!(!exporting.is_finished(), "a locked key was copied");
        assert!(!copy.exists());
        key.destroy_message_pad(message).unwrap();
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
        key.file().rewind().unwrap();
        let mut copy = Vec::new();
        key.file().read_to_end(&mut copy).unwrap();
        assert_eq!(copy, pad);
    }

    #[test]
    fn a_cell_without_its_mac_bytes_is_destroyed() {
        let mut cells = labelled_cells(3);
        // As the pad of a message in cells 5-7.
        let message = span(5, 2 * ONE_CELL + 1);
        assert_eq!(first_destroyed_cell(message, &cells), None);
        let cell = CELL_LEN;
        cells[2 * cell..2 * cell + mac::KEY_LEN].fill(0);
        assert_eq!(first_destroyed_cell(message, &cells), Some(7));
        // One nonzero MAC byte, the last: not destroyed.
        cells[2 * cell + 31] = 1;
        assert_eq!(first_destroyed_cell(message, &cells), None);
        // Zeros in the encryption bytes alone don't count.
        cells[mac::KEY_LEN..cell].fill(0);
        assert_eq!(first_destroyed_cell(message, &cells), None);
    }

    #[test]
    fn a_half_destroyed_cell_is_finished_and_a_whole_one_left_alone() {
        let (path, pad) = temp_key("finish", 5);
        let (cell, mac) = (CELL_LEN, mac::KEY_LEN);
        // A message in cells 1-3.
        let message = span(1, 2 * ONE_CELL + 1);
        let mac_key = || open(&path).surviving_mac_key(message).unwrap();
        let finish = |span: Span| open(&path).zero_half_destroyed_cells(span);
        assert_eq!(mac_key().unwrap(), pad[cell..cell + mac]);

        // Intact: nothing to finish.
        assert_eq!(finish(message).unwrap(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), pad);

        // Interrupted in step 1, after the last cell's MAC bytes: only that
        // cell is finished.
        let mut bytes = pad.clone();
        bytes[3 * cell..3 * cell + mac].fill(0);
        std::fs::write(&path, &bytes).unwrap();
        assert!(open(&path).read_message_pad(message).unwrap().is_err());
        assert!(mac_key().is_some(), "the message's MAC key is still there");
        assert_eq!(finish(message).unwrap(), 1);
        let after = std::fs::read(&path).unwrap();
        assert_eq!(after[..3 * cell], pad[..3 * cell]);
        assert!(after[3 * cell..4 * cell].iter().all(|&b| b == 0));
        assert_eq!(after[4 * cell..], pad[4 * cell..]);

        // Interrupted in step 3, a cell and a half in.
        let mut bytes = pad.clone();
        for i in 1..4 {
            bytes[i * cell..i * cell + mac].fill(0);
        }
        bytes[cell..2 * cell + 500].fill(0);
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(mac_key(), None);
        assert_eq!(finish(message).unwrap(), 2);
        let after = std::fs::read(&path).unwrap();
        assert_eq!(after[..cell], pad[..cell], "cell before");
        assert!(after[cell..4 * cell].iter().all(|&b| b == 0));
        assert_eq!(after[4 * cell..], pad[4 * cell..], "cells after");
        // Idempotent.
        assert_eq!(finish(message).unwrap(), 0);

        // Out-of-range spans touch nothing.
        assert!(finish(span(4, ONE_CELL + 1)).is_err());
        assert!(finish(span(1 << 30, 1)).is_err());
        assert!(open(&path).surviving_mac_key(span(1 << 30, 1)).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), after);
    }

    #[test]
    fn intact_cells_are_counted() {
        let (path, _) = temp_key("intact", 6);
        let mut key = open(&path);
        let intact =
            |key: &mut KeyFile, start: u32, end: u32| key.intact_cells(start, end).unwrap();
        assert_eq!(intact(&mut key, 0, 6), Some((0, 6)));
        assert_eq!(intact(&mut key, 2, 5), Some((2, 3)));
        assert_eq!(intact(&mut key, 3, 3), None);
        assert_eq!(intact(&mut key, 5, 2), None);

        // Destroy cells 1-3.
        key.destroy_message_pad(span(1, 2 * ONE_CELL + 1)).unwrap();
        assert_eq!(intact(&mut key, 0, 6), Some((0, 3)));
        assert_eq!(intact(&mut key, 1, 6), Some((4, 2)));
        assert_eq!(intact(&mut key, 1, 4), None);
        assert_eq!(intact(&mut key, 0, 1), Some((0, 1)));

        assert!(key.intact_cells(0, 7).is_err());
        assert!(key.intact_cells(6, 7).is_err());
    }

    #[test]
    fn a_message_is_looked_for_nearest_first_in_both_directions() {
        let (path, _) = temp_key("starts", 6);
        let key = open(&path);
        let starts =
            |origin: u32, cells: u64| -> Vec<u32> { key.starts_around(origin, cells).collect() };
        assert_eq!(starts(2, 1), [1, 3, 0, 4, 5]);
        assert_eq!(starts(3, 1), [2, 4, 1, 5, 0]);
        assert_eq!(starts(0, 1), [1, 2, 3, 4, 5]);
        assert_eq!(starts(5, 1), [4, 3, 2, 1, 0]);
        // Only where the key has room for the whole message.
        assert_eq!(starts(2, 3), [1, 3, 0]);
        assert_eq!(starts(3, 3), [2, 1, 0]);
        assert_eq!(starts(0, 6), [] as [u32; 0]);
        assert_eq!(starts(1, 6), [0]);
        assert_eq!(starts(0, 7), [] as [u32; 0]);
        assert_eq!(starts(3, u64::from(u32::MAX)), [] as [u32; 0]);
        assert_eq!(starts(3, u64::MAX), [] as [u32; 0]);
        // An origin at the end of the key, or far past it.
        assert_eq!(starts(6, 1), [5, 4, 3, 2, 1, 0]);
        assert_eq!(starts(6, 5), [1, 0]);
        assert_eq!(starts(u32::MAX, 2), [4, 3, 2, 1, 0]);
        assert_eq!(starts(u32::MAX, 1), [5, 4, 3, 2, 1, 0]);

        // A key smaller than a cell. (The key is closed first: an open one is
        // locked.)
        drop(key);
        std::fs::write(&path, [1u8; CELL_LEN - 1]).unwrap();
        let small = open(&path);
        assert_eq!(small.starts_around(0, 1).count(), 0);
        assert_eq!(small.starts_around(1, 1).count(), 0);
    }

    #[test]
    fn destroyed_cells_are_counted_in_a_whole_key() {
        let (path, _) = temp_key("copied", 6);
        let destroyed = || open(&path).destroyed_cells().unwrap();
        assert_eq!(destroyed(), 0);

        // A message in cells 1-3.
        open(&path)
            .destroy_message_pad(span(1, 2 * ONE_CELL + 1))
            .unwrap();
        assert_eq!(destroyed(), 3);

        // A cell that has only lost its MAC bytes counts. The partial cell at
        // the end doesn't, whatever it holds.
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[5 * CELL_LEN..5 * CELL_LEN + mac::KEY_LEN].fill(0);
        bytes[6 * CELL_LEN..].fill(0);
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(destroyed(), 4);

        // After counting, the same handle can be rewound and read in full, as
        // an export does.
        let mut key = open(&path);
        assert_eq!(key.destroyed_cells().unwrap(), 4);
        key.file().rewind().unwrap();
        let mut copy = Vec::new();
        key.file().read_to_end(&mut copy).unwrap();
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

    #[test]
    fn xor_round_trips() {
        let pad = [0x5a, 0xff, 0x00, 0x13];
        let mut data = *b"abcd";
        xor_in_place(&mut data, &pad);
        assert_ne!(&data, b"abcd");
        xor_in_place(&mut data, &pad);
        assert_eq!(&data, b"abcd");
    }
}
