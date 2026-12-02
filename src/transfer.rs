//! Key export and import, raw or armored as a PADDY KEY block.

use crate::armor::{self, ArmorWriter};
use crate::fsutil::{FileKind, TempFile, ensure_absent, file_kind, read_full};
use crate::label::{self, Armor};
use crate::pad::{KeyFile, check_usable_size};
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, IsTerminal, Seek, Write};
use std::path::Path;

/// Copies the raw key at `src` to `dest`, armored if `armored` (with a
/// checksum line if `checksum`). Never overwrites `dest`, which appears only
/// once fully written.
///
/// Returns the number of destroyed cells (see
/// [`KeyFile::destroyed_cells`]), which are zeros in the copy too.
///
/// The key stays locked across the count and the copy (see [`KeyFile`]), so
/// the count matches the copy and no message's pad is half destroyed in it.
/// The key is opened read-only, so a key that isn't writable can be exported.
pub fn export_key(src: &Path, dest: &Path, armored: bool, checksum: bool) -> Result<u64> {
    let mut copy = begin_export(dest)?;
    let mut key = KeyFile::open_read_only(src)?;
    let destroyed = key.destroyed_cells()?;
    copy_key(key.file(), &mut copy, armored, checksum)?;
    copy.persist()?;
    Ok(destroyed)
}

/// Creates the temporary file beside `dest` that an export is written to
/// (see [`TempFile`]). Errors if `dest` exists or the file can't be created.
///
/// Separate from [`copy_key`] for a key that is yet to be generated, which
/// can take hours: creating the file first makes an unwritable destination
/// fail up front, and persisting it only once the key is stored means that
/// no export appears for a key that wasn't kept.
pub fn begin_export(dest: &Path) -> Result<TempFile> {
    ensure_absent(dest)?;
    TempFile::beside(dest)
}

/// Copies the whole raw key in `src` into `copy`, armored if `armored`.
/// `checksum` applies only to an armored copy.
///
/// `src` is an open file, not a path: a key is read only through the handle
/// that holds its lock (see [`TempFile`] and [`KeyFile::file`]).
pub fn copy_key(src: &mut File, copy: &mut TempFile, armored: bool, checksum: bool) -> Result<()> {
    src.rewind().context("could not read the key")?;
    let mut input = BufReader::new(src);
    let mut out = BufWriter::new(copy.file());
    if armored {
        let mut armored = ArmorWriter::new(out, Armor::Key, checksum)?;
        io::copy(&mut input, &mut armored)?;
        armored.finish()?;
    } else {
        io::copy(&mut input, &mut out)?;
        out.flush()?;
    }
    Ok(())
}

/// Inverse of [`export_key`], except that the key is left in a temporary
/// file beside `dest` for the caller to test before persisting. Also returns
/// whether the key was verified against a checksum: only an armored key
/// whose block states one is (a mismatch is an error).
///
/// A source that [`check_source`] or [`check_not_a_block`] rules out is
/// rejected before any of it is copied. The caller checks the size of what
/// was copied.
///
/// The temporary file is created before the source is read, which can be
/// slow for a pipe: it is what marks a key as being added meanwhile (see
/// `store::Contact::delete`).
pub fn import_key(src: &Path, dest: &Path, armored: bool) -> Result<(TempFile, bool)> {
    let file = File::open(src).with_context(|| format!("could not open {}", src.display()))?;
    check_source(&file, src, armored)?;
    let mut new = TempFile::beside(dest)?;
    let mut input = BufReader::new(file);
    let mut out = BufWriter::new(new.file());
    let mut checked = false;
    if armored {
        let context = || format!("could not decode {}", src.display());
        // Only the first block is read.
        let (found, line_no) = label::find_begin(&mut input).with_context(context)?;
        let key = Armor::Key.label();
        if found != key {
            bail!(
                "{} contains a {found} block, not a {key} block",
                src.display()
            );
        }
        checked =
            armor::decode_body(Armor::Key, &mut input, line_no, &mut out).with_context(context)?;
    } else {
        let unreadable = || format!("could not read {}", src.display());
        // As much as [`label::find_block`] looks at, checked before any of
        // the key is copied.
        let mut head = vec![0; label::BLOCK_SEARCH_LEN + 1];
        let read = read_full(&mut input, &mut head).with_context(unreadable)?;
        head.truncate(read);
        check_not_a_block(&head, src)?;
        out.write_all(&head)?;
        io::copy(&mut input, &mut out).with_context(unreadable)?;
    }
    out.flush()?;
    drop(out);
    Ok((new, checked))
}

/// Errors if `head`, the start of a key that is being imported raw from
/// `src`, contains an armored block (see [`label::find_block`]).
///
/// Imported raw, the block's base64 text would become the pad: not random,
/// and not what the other party holds. The randomness tests would reject it,
/// but without saying why, and they can be skipped. This check can't be, and
/// its error for a key block says to pass `--armor`. Random key bytes don't
/// contain a BEGIN line by chance (see [`label::find_block`]).
fn check_not_a_block(head: &[u8], src: &Path) -> Result<()> {
    let Some((found, line_no, _)) = label::find_block(head) else {
        return Ok(());
    };
    let src = src.display();
    if found == Armor::Key.label() {
        bail!(
            "{src} is a {found} block (it begins on line {line_no}), not a raw key: give --armor \
             to import the key in the block"
        );
    }
    bail!("{src} is a {found} block (it begins on line {line_no}), not a key");
}

/// Errors for a source that can be ruled out as a key without reading it:
///
/// - a character device other than a terminal (a key block can be pasted
///   into one): it never ends, so the copy would fill the disk;
/// - a regular file, imported raw, of a size that no key has (see
///   [`check_usable_size`]).
///
/// Nothing is known in advance about a pipe, or about the size of the key in
/// an armored file.
fn check_source(file: &File, src: &Path, armored: bool) -> Result<()> {
    let unreadable = || format!("could not read {}", src.display());
    let kind = file_kind(file).with_context(unreadable)?;
    if kind == FileKind::CharDevice && !file.is_terminal() {
        bail!(
            "{} is a character device, which never ends: `keys import` takes a file, or a pipe \
             from a program that reads one. To make a key from a device, use `paddy generate \
             --entropy-file`",
            src.display()
        );
    }
    if kind == FileKind::Regular && !armored {
        let size = file.metadata().with_context(unreadable)?.len();
        check_usable_size(size).with_context(|| format!("{} can't be imported", src.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::MAX_KEY_LEN;
    use crate::testutil::{random_file, temp_path};

    /// Rejected by size alone: no temporary file is created beside `dest`.
    #[test]
    fn a_file_of_no_size_for_a_key_is_not_copied() {
        let dir = temp_path("transfer-size");
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("key");
        let refusal = |src: &Path| match import_key(src, &dest, false) {
            Ok(_) => panic!("{} was imported", src.display()),
            Err(e) => format!("{e:#}"),
        };
        let files = || std::fs::read_dir(&dir).unwrap().count();

        let (short, _) = random_file("transfer-short", 1023);
        let err = refusal(&short);
        assert!(
            err.contains("can't be imported: a key of 1023 bytes is too small"),
            "{err}"
        );
        assert_eq!(files(), 0);

        // Larger than any key: a sparse file, if the filesystem supports one.
        let large = dir.join("large");
        let sparse = File::create(&large).and_then(|file| file.set_len(MAX_KEY_LEN + 1));
        if sparse.is_ok() {
            let err = refusal(&large);
            assert!(
                err.contains("can't be imported") && err.contains("is too large"),
                "{err}"
            );
        }
        let _ = std::fs::remove_file(&large);
        assert_eq!(files(), 0);

        // One cell: the smallest key.
        let (cell, pad) = random_file("transfer-cell", 1024);
        let (mut new, checked) = import_key(&cell, &dest, false).unwrap();
        assert!(!checked, "a raw key has no checksum");
        let mut copy = Vec::new();
        new.file().rewind().unwrap();
        io::Read::read_to_end(new.file(), &mut copy).unwrap();
        assert_eq!(copy, pad);
    }

    #[test]
    fn a_block_is_not_imported_as_it_is() {
        let dir = temp_path("transfer-block");
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("key");
        let src = temp_path("transfer-block-src");
        // Imports a file holding `text`. Returns the key and whether it was
        // checksummed, or the error message.
        let import = |text: &[u8], armored: bool| {
            std::fs::write(&src, text).unwrap();
            let imported = import_key(&src, &dest, armored).map(|(mut new, checked)| {
                let mut key = Vec::new();
                new.file().rewind().unwrap();
                io::Read::read_to_end(new.file(), &mut key).unwrap();
                (key, checked)
            });
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            imported.map_err(|e| format!("{e:#}"))
        };
        let (_, pad) = random_file("transfer-block-pad", 3000);

        let block = armor::encode(Armor::Key, &pad, true);
        let err = import(block.as_bytes(), false).unwrap_err();
        assert!(
            err.contains("is a PADDY KEY block (it begins on line 1), not a raw key")
                && err.ends_with("give --armor to import the key in the block"),
            "{err}"
        );
        // Also after other text, and when truncated.
        let mail = format!("Hi Bob,\r\n\r\n{}", block.replace('\n', "\r\n"));
        let err = import(mail.as_bytes(), false).unwrap_err();
        assert!(err.contains("(it begins on line 3)"), "{err}");
        let unchecked = armor::encode(Armor::Key, &pad, false);
        let cut = &unchecked[..unchecked.len() / 2];
        assert!(import(cut.as_bytes(), false).is_err());
        assert_eq!(import(block.as_bytes(), true), Ok((pad.clone(), true)));
        assert_eq!(import(mail.as_bytes(), true), Ok((pad.clone(), true)));

        let message = armor::encode(Armor::Message, &pad, false);
        let err = import(message.as_bytes(), false).unwrap_err();
        assert!(
            err.ends_with("is a PADDY MESSAGE block (it begins on line 1), not a key"),
            "{err}"
        );
        let err = import(message.as_bytes(), true).unwrap_err();
        assert!(err.contains("contains a PADDY MESSAGE block"), "{err}");

        // Sizes around the searched prefix: both it and the rest are copied.
        let searched = label::BLOCK_SEARCH_LEN;
        for size in [1024, 3000, searched, searched + 1, searched + 2, 200_000] {
            let (_, pad) = random_file("transfer-block-pad", size);
            assert_eq!(import(&pad, false), Ok((pad.clone(), false)), "{size}");
        }
    }
}
