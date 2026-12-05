//! Shared by `encrypt` and `decrypt`: key resolution, the usage record, and
//! input and output.

use crate::fsutil::{FileKind, create_output_file, file_kind, is_same_file, sync_parent};
use crate::interrupt;
use crate::pad::KeyFile;
use crate::store::{Contact, KeyKind, KeyRef, LockedKeys, Name};
use anyhow::{Result, bail};
use paddy_core::Format;
use std::fs::{File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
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

/// What a command reads: the data to encrypt, or the message to decrypt.
///
/// A regular file is read as it is needed, so one that is larger than the
/// memory that there is can be worked through (see `paddy_core`). Anything
/// else (stdin, a pipe, a device) is read into memory first: it has no
/// length until it ends, and can't be read a second time.
///
/// The input is as long as it was when it was opened, whoever measures it
/// and whenever. A command sizes what it is about to write from that length,
/// and `paddy_core` measures the input again, later, by seeking to its end:
/// the two have to agree even if the file has grown in between, which it has
/// time to do while a command waits for a key's lock. What a file has gained
/// since is not read. One that has lost some of its length fails to read
/// where it now ends.
pub struct Input {
    /// `None` for stdin, and for what didn't come from a file.
    path: Option<PathBuf>,
    source: Source,
}

enum Source {
    /// A regular file, and its length when it was opened.
    File(File, u64),
    Memory(Cursor<Vec<u8>>),
}

impl Input {
    /// Opens the input at `path`, or stdin if `None`.
    pub fn open(path: Option<&Path>) -> Result<Input> {
        let source = (|| -> io::Result<Source> {
            let mut bytes = Vec::new();
            match path {
                Some(path) => {
                    let mut file = File::open(path)?;
                    if file_kind(&file)? == FileKind::Regular {
                        let len = file.metadata()?.len();
                        return Ok(Source::File(file, len));
                    }
                    file.read_to_end(&mut bytes)?;
                }
                None => {
                    io::stdin().lock().read_to_end(&mut bytes)?;
                }
            }
            Ok(Source::Memory(Cursor::new(bytes)))
        })();
        Ok(Input {
            path: path.map(Path::to_path_buf),
            source: source.map_err(|e| read_error(path, e))?,
        })
    }

    /// Input that is in memory already.
    pub fn memory(bytes: Vec<u8>) -> Input {
        Input {
            path: None,
            source: Source::Memory(Cursor::new(bytes)),
        }
    }

    /// The size of all of the input, wherever it has been read to.
    pub fn size(&self) -> u64 {
        match &self.source {
            Source::File(_, len) => *len,
            Source::Memory(bytes) => bytes.get_ref().len() as u64,
        }
    }

    /// Reads a file into memory, and goes on from its start: every reader
    /// seeks to where it reads from. For a command whose output would
    /// replace the file while it is still being read (see
    /// [`Output::replaces`]).
    ///
    /// Errors if the file is shorter than it was when it was opened.
    pub fn load(&mut self) -> Result<()> {
        let Source::File(file, len) = &mut self.source else {
            return Ok(());
        };
        let mut bytes = Vec::new();
        let loaded = (|| -> io::Result<()> {
            file.rewind()?;
            let read = file.take(*len).read_to_end(&mut bytes)?;
            if (read as u64) < *len {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Ok(())
        })();
        loaded.map_err(|e| self.error(e))?;
        self.source = Source::Memory(Cursor::new(bytes));
        Ok(())
    }

    /// Whether `file`, which was opened at `path`, is the file that this
    /// reads from, under this name or another.
    fn is_file(&self, file: &File, path: &Path) -> bool {
        match (&self.source, &self.path) {
            (Source::File(own, _), Some(own_path)) => is_same_file(own, own_path, file, path),
            _ => false,
        }
    }

    /// `error`, which reading the input gave, with where it was read from.
    pub fn error(&self, error: io::Error) -> anyhow::Error {
        read_error(self.path.as_deref(), error)
    }
}

/// `error`, which reading the input at `path` (stdin if `None`) gave, with
/// where it was read from.
fn read_error(path: Option<&Path>, error: io::Error) -> anyhow::Error {
    let context = match path {
        Some(path) => format!("could not read {}", path.display()),
        None => "could not read stdin".to_string(),
    };
    anyhow::Error::new(error).context(context)
}

impl Read for Input {
    /// A file is read no further than where it ended when it was opened.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.source {
            Source::File(file, len) => {
                let left = len.saturating_sub(file.stream_position()?);
                let wanted = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                file.read(&mut buf[..wanted])
            }
            Source::Memory(bytes) => bytes.read(buf),
        }
    }
}

impl Seek for Input {
    /// The end of a file is where it ended when it was opened.
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        match &mut self.source {
            Source::File(file, len) => {
                let to = match to {
                    SeekFrom::End(back) => {
                        let at = len.checked_add_signed(back).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "seek to before the start of the input",
                            )
                        })?;
                        SeekFrom::Start(at)
                    }
                    to => to,
                };
                file.seek(to)
            }
            Source::Memory(bytes) => bytes.seek(to),
        }
    }
}

pub fn format_of(sequential: bool) -> Format {
    if sequential {
        Format::Sequential
    } else {
        Format::Unordered
    }
}

/// The output destination: a file, or stdout. Opened before anything
/// irreversible (erasing pad) or slow (reading a message through), so that
/// an unwritable path fails first. An existing file isn't truncated until
/// the first write or flush, so a run that fails in between leaves it
/// intact, and a file that was created for a run that writes nothing is
/// removed again.
pub struct Output {
    /// `None` for stdout.
    path: Option<PathBuf>,
    file: Option<File>,
    /// See [`Output::open`].
    secret: bool,
    /// The file didn't exist until this created it.
    created: bool,
    /// Something was written, or is about to be: the file has been truncated.
    begun: bool,
}

impl Output {
    /// Opens `path`, or stdout if `None`. With `secret` (decrypted output), a
    /// new file is created user-only, and a flush syncs the file and its
    /// directory entry: the pad that decrypted the data is about to be
    /// erased.
    ///
    /// Errors if the file is `key` itself, under any name: the output would
    /// replace the key. The file is untouched at that point. Errors too if
    /// it is a symbolic link to a file that doesn't exist: the output is
    /// only created under the name that was given for it.
    ///
    /// A missing file is created new (see [`interrupt::create`]), so it has
    /// no other name to be the key under.
    pub fn open(path: Option<&Path>, secret: bool, key: &KeyFile) -> Result<Output> {
        let mut output = Output {
            path: path.map(Path::to_path_buf),
            file: None,
            secret,
            created: false,
            begun: false,
        };
        let Some(path) = path else {
            return Ok(output);
        };
        match OpenOptions::new().write(true).open(path) {
            Ok(file) if key.is_file(&file, path) => bail!(
                "--output {} is the key file itself: write to another file",
                path.display()
            ),
            Ok(file) => output.file = Some(file),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(path).is_ok() {
                    bail!(
                        "--output {} is a symbolic link to a file that doesn't exist: give \
                         the name of that file",
                        path.display()
                    );
                }
                let created = interrupt::create(path, || create_output_file(path, secret));
                output.file = Some(created.map_err(|e| output.error(e))?);
                output.created = true;
            }
            Err(e) => return Err(output.error(e)),
        }
        Ok(output)
    }

    /// Whether this would replace the file that `input` is read from. An
    /// output file is truncated when it is first written to, which is while
    /// such an input is still being read: the caller has to read it first
    /// (see [`Input::load`]).
    pub fn replaces(&self, input: &Input) -> bool {
        match (&self.file, &self.path) {
            (Some(file), Some(path)) => input.is_file(file, path),
            _ => false,
        }
    }

    /// Whether anything was written.
    pub fn begun(&self) -> bool {
        self.begun
    }

    /// Readies the output for its contents, replacing a file's. This is
    /// where a command can no longer be stopped harmlessly (see
    /// [`interrupt::hold`]).
    ///
    /// Only a regular file is truncated. A device or a pipe has nothing to
    /// truncate.
    fn begin(&mut self) -> io::Result<()> {
        if self.begun {
            return Ok(());
        }
        interrupt::hold();
        if let Some(file) = &self.file
            && file_kind(file)? == FileKind::Regular
        {
            file.set_len(0)?;
        }
        self.begun = true;
        Ok(())
    }

    /// `error`, which writing the output gave, with where it was written to.
    pub fn error(&self, error: io::Error) -> anyhow::Error {
        let context = match &self.path {
            Some(path) => format!("could not write {}", path.display()),
            None => "could not write to stdout".to_string(),
        };
        anyhow::Error::new(error).context(context)
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.begin()?;
        match &mut self.file {
            Some(file) => file.write(buf),
            None => io::stdout().write(buf),
        }
    }

    /// Also what writes empty output: `write_all` of nothing writes nothing.
    ///
    /// Only a regular file is synced. A sync fails on a pipe or on
    /// `/dev/null`, after the data has been written.
    fn flush(&mut self) -> io::Result<()> {
        self.begin()?;
        let (Some(file), Some(path)) = (&self.file, &self.path) else {
            return io::stdout().flush();
        };
        if self.secret {
            if file_kind(file)? == FileKind::Regular {
                file.sync_all()?;
            }
            sync_parent(path);
        }
        Ok(())
    }
}

impl Drop for Output {
    /// Removes a file that [`Output::open`] created and nothing was written
    /// to: the command failed before it had anything to write.
    fn drop(&mut self) {
        if let (Some(path), true, false) = (&self.path, self.created, self.begun) {
            interrupt::discard(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::read_full;
    use crate::testutil::{random_file, temp_path};
    use std::fs;

    /// What `paddy_core` measures by seeking is what the command sized its
    /// message from, whatever has happened to the file since.
    #[test]
    fn a_file_is_as_long_as_it_was_when_it_was_opened() {
        let (path, data) = random_file("crypt-input-length", 5000);
        let open = || Input::open(Some(&path)).unwrap();
        let all_of = |input: &mut Input| {
            let mut all = Vec::new();
            input.rewind().unwrap();
            input.read_to_end(&mut all).unwrap();
            all
        };

        // The file grows once it is open.
        let mut input = open();
        let mut longer = OpenOptions::new().append(true).open(&path).unwrap();
        longer.write_all(&[7; 3000]).unwrap();
        assert_eq!(input.size(), 5000);
        assert_eq!(input.seek(SeekFrom::End(0)).unwrap(), 5000);
        assert_eq!(input.seek(SeekFrom::End(-1000)).unwrap(), 4000);
        assert!(input.seek(SeekFrom::End(-5001)).is_err());
        assert_eq!(all_of(&mut input), data);
        // A read that starts before the end stops there, and one that
        // starts past it reads nothing.
        let mut buf = [0u8; 100];
        input.seek(SeekFrom::Start(4990)).unwrap();
        assert_eq!(read_full(&mut input, &mut buf).unwrap(), 10);
        assert_eq!(buf[..10], data[4990..]);
        input.seek(SeekFrom::Start(6000)).unwrap();
        assert_eq!(input.read(&mut buf).unwrap(), 0);
        // In memory it is no longer.
        input.load().unwrap();
        assert_eq!(input.size(), 5000);
        assert_eq!(all_of(&mut input), data);
        // Opened now, it is all there.
        assert_eq!(open().size(), 8000);
        assert_eq!(all_of(&mut open())[5000..], [7; 3000]);

        // The file is cut short once it is open: it can't be read to where
        // it ended, which is an error and not a shorter input.
        let mut input = open();
        // (Not through `longer`: a file that is open to be appended to can't
        // be cut short everywhere.)
        let shorter = OpenOptions::new().write(true).open(&path).unwrap();
        shorter.set_len(6000).unwrap();
        assert_eq!(input.size(), 8000);
        assert_eq!(input.seek(SeekFrom::End(0)).unwrap(), 8000);
        input.rewind().unwrap();
        let err = input.read_exact(&mut [0u8; 8000]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let err = format!("{:#}", input.load().unwrap_err());
        assert!(err.contains("could not read"), "{err}");

        // What was never a file has the length that it was read to.
        let mut memory = Input::memory(data.clone());
        assert_eq!(memory.size(), 5000);
        assert_eq!(memory.seek(SeekFrom::End(0)).unwrap(), 5000);
        assert_eq!(all_of(&mut memory), data);
    }

    #[test]
    fn an_output_file_keeps_its_contents_until_it_is_written() {
        let dir = temp_path("crypt-output");
        fs::create_dir_all(&dir).unwrap();
        let (key_path, pad) = random_file("crypt-output-key", 1024);
        let key = KeyFile::open(&key_path).unwrap();
        let open = |path: &Path, secret: bool| Output::open(Some(path), secret, &key).unwrap();
        let write = |mut output: Output, data: &[u8]| {
            output.write_all(data).unwrap();
            output.flush().unwrap();
        };
        let path = dir.join("out");

        fs::write(&path, b"what was there before").unwrap();
        let output = open(&path, true);
        assert_eq!(fs::read(&path).unwrap(), b"what was there before");
        // Never written to, so it is left as it was.
        drop(output);
        assert_eq!(fs::read(&path).unwrap(), b"what was there before");
        // Shorter than what it replaces, to show that the file is truncated.
        write(open(&path, true), b"new");
        assert_eq!(fs::read(&path).unwrap(), b"new");
        // Empty output replaces it too.
        write(open(&path, false), b"");
        assert_eq!(fs::read(&path).unwrap(), b"");

        // A file that doesn't exist is created, and only stays if it is
        // written to.
        let new = dir.join("new");
        let unused = open(&new, false);
        assert!(new.exists());
        drop(unused);
        assert!(!new.exists());
        write(open(&new, false), b"made");
        assert_eq!(fs::read(&new).unwrap(), b"made");

        for (unwritable, why) in [
            (dir.join("no-such-directory/out"), "could not write"),
            (key_path.to_path_buf(), "is the key file itself"),
        ] {
            let Err(err) = Output::open(Some(&unwritable), true, &key) else {
                panic!("{} was taken as output", unwritable.display());
            };
            assert!(err.to_string().contains(why), "{err}");
        }
        assert_eq!(fs::read(&key_path).unwrap(), pad);

        // Nor is a file created through a link that leads nowhere.
        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::os::unix::fs::symlink(dir.join("nothing"), &link).unwrap();
            let Err(err) = Output::open(Some(&link), true, &key) else {
                panic!("a link to nothing was taken as output");
            };
            assert!(err.to_string().contains("is a symbolic link"), "{err}");
            assert!(!dir.join("nothing").exists());
        }

        // `/dev/null` can't be synced, and is written to all the same.
        #[cfg(unix)]
        for secret in [false, true] {
            write(open(Path::new("/dev/null"), secret), b"gone");
        }
    }
}
