//! Unix backend: creation modes, file kinds, and file identity and link
//! counts, all from `std::os::unix`.

use super::FileKind;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

pub fn create_private_dirs(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

pub fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub fn open_or_create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

pub fn file_kind(file: &File) -> io::Result<FileKind> {
    let kind = file.metadata()?.file_type();
    Ok(if kind.is_file() {
        FileKind::Regular
    } else if kind.is_dir() {
        FileKind::Directory
    } else if kind.is_block_device() {
        FileKind::Storage
    } else if kind.is_char_device() {
        FileKind::CharDevice
    } else {
        FileKind::Other
    })
}

pub struct FileInfo {
    /// Device and inode number.
    pub id: (u64, u64),
    /// Hard-link count: 1 for a file with a single name.
    pub links: u64,
    regular: bool,
}

impl FileInfo {
    fn new(meta: &fs::Metadata) -> FileInfo {
        FileInfo {
            id: (meta.dev(), meta.ino()),
            links: meta.nlink(),
            regular: meta.is_file(),
        }
    }

    pub fn of(file: &File) -> io::Result<FileInfo> {
        Ok(FileInfo::new(&file.metadata()?))
    }

    /// Doesn't follow a symlink at `path`.
    pub fn at(path: &Path) -> io::Result<FileInfo> {
        Ok(FileInfo::new(&fs::symlink_metadata(path)?))
    }

    pub fn is_regular(&self) -> bool {
        self.regular
    }
}
