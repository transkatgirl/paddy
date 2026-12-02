//! Shared by `encrypt` and `decrypt`: key resolution, the usage record, and
//! input and output.

use crate::fsutil::{FileKind, create_output_file, file_kind, sync_parent};
use crate::pad::KeyFile;
use crate::store::{Contact, KeyKind, KeyRef, LockedKeys, Name};
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// A [`KeyRef`] resolved to a file on disk.
pub struct ResolvedKey {
    pub path: PathBuf,
    /// `None` for a bare key file, which has no usage record.
    pub stored: Option<(Contact, Name)>,
}

impl ResolvedKey {
    pub fn resolve(key: KeyRef, kind: KeyKind) -> Result<ResolvedKey> {
        let (path, stored) = match key {
            KeyRef::Path(path) => {
                if !path.is_file() {
                    bail!("key file {} does not exist", path.display());
                }
                (path, None)
            }
            KeyRef::Stored { user, key: name } => {
                let contact = Contact::open(&user)?;
                let path = contact.existing_key(kind, &name)?;
                (path, Some((contact, name)))
            }
        };
        Ok(ResolvedKey { path, stored })
    }

    /// Locks and loads the contact's `keys.toml`, returned with the name of
    /// this key's entry. `None` for a key file.
    ///
    /// The lock is held for as long as the result is, so that concurrent
    /// runs can't use the same pad. Records are in cells, so even a
    /// hand-edited one is a cell boundary.
    pub fn lock_record(&self) -> Result<Option<(LockedKeys<'_>, &Name)>> {
        let Some((contact, name)) = &self.stored else {
            return Ok(None);
        };
        Ok(Some((contact.lock_keys()?, name)))
    }
}

pub fn read_input(path: Option<&Path>) -> Result<Vec<u8>> {
    match path {
        Some(path) => {
            std::fs::read(path).with_context(|| format!("could not read {}", path.display()))
        }
        None => {
            let mut buf = Vec::new();
            io::stdin()
                .lock()
                .read_to_end(&mut buf)
                .context("could not read stdin")?;
            Ok(buf)
        }
    }
}

/// The output destination. Opened before anything irreversible (spending or
/// destroying pad), so that an unwritable path fails first. An existing file
/// isn't truncated until [`Output::write`], so a run that fails in between
/// leaves it intact.
pub enum Output {
    Stdout,
    File {
        file: File,
        path: PathBuf,
        /// See [`Output::open`].
        secret: bool,
    },
}

impl Output {
    /// Opens `path`, or stdout if `None`. With `secret` (decrypted output), a
    /// new file is created user-only, and [`Output::write`] syncs the file
    /// and its directory entry before returning: the pad that decrypted the
    /// data is about to be destroyed.
    ///
    /// Errors if the file is `key` itself, under any name: the output would
    /// replace the key. The file is untouched at that point.
    pub fn open(path: Option<&Path>, secret: bool, key: &KeyFile) -> Result<Output> {
        match path {
            Some(path) => {
                let file = create_output_file(path, secret)
                    .with_context(|| format!("could not write {}", path.display()))?;
                if key.is_file(&file, path) {
                    bail!(
                        "--output {} is the key file itself: write to another file",
                        path.display()
                    );
                }
                Ok(Output::File {
                    file,
                    path: path.to_path_buf(),
                    secret,
                })
            }
            None => Ok(Output::Stdout),
        }
    }

    /// Writes `data`, replacing a file's contents.
    ///
    /// Only a regular file is truncated and synced. A device or a pipe has
    /// nothing to truncate, and a sync fails there (on a pipe, or on
    /// `/dev/null`) after the data has been written.
    pub fn write(self, data: &[u8]) -> Result<()> {
        match self {
            Output::File {
                mut file,
                path,
                secret,
            } => {
                (|| -> io::Result<()> {
                    let stored = file_kind(&file)? == FileKind::Regular;
                    if stored {
                        file.set_len(0)?;
                    }
                    file.write_all(data)?;
                    if secret && stored {
                        file.sync_all()?;
                    }
                    Ok(())
                })()
                .with_context(|| format!("could not write {}", path.display()))?;
                if secret {
                    sync_parent(&path);
                }
                Ok(())
            }
            Output::Stdout => {
                let mut out = io::stdout().lock();
                out.write_all(data)
                    .and_then(|()| out.flush())
                    .context("could not write to stdout")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{random_file, temp_path};
    use std::fs;

    #[test]
    fn an_output_file_keeps_its_contents_until_it_is_written() {
        let dir = temp_path("crypt-output");
        fs::create_dir_all(&dir).unwrap();
        let (key_path, _) = random_file("crypt-output-key", 1024);
        let key = KeyFile::open(&key_path).unwrap();
        let open = |path: &Path, secret: bool| Output::open(Some(path), secret, &key).unwrap();
        let path = dir.join("out");

        fs::write(&path, b"what was there before").unwrap();
        let output = open(&path, true);
        assert_eq!(fs::read(&path).unwrap(), b"what was there before");
        // Shorter than what it replaces, to show that the file is truncated.
        output.write(b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");

        let new = dir.join("new");
        open(&new, false).write(b"made").unwrap();
        assert_eq!(fs::read(&new).unwrap(), b"made");

        // `/dev/null` can't be synced, and is written to all the same.
        #[cfg(unix)]
        for secret in [false, true] {
            let null = open(Path::new("/dev/null"), secret);
            null.write(b"gone").unwrap();
        }
    }
}
