//! Windows backend, for what the standard library has no stable API for:
//! file identity and link counts, handle types, and files and directories
//! that are owner-only from the moment they are created.
//!
//! The Windows API is called through the `windows` crate. All unsafe calls to
//! it are in this module, behind safe functions.

use super::FileKind;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;

// `::windows` is the crate, not this module.
use ::windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use ::windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use ::windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_CREATION_DISPOSITION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_CHAR, FILE_TYPE_DISK,
    GetFileInformationByHandle, GetFileType, OPEN_ALWAYS,
};
use ::windows::core::{PCWSTR, w};

/// SDDL for a directory: a protected DACL (one that inherits nothing from the
/// parent) with a single entry, full access for the owner, which is inherited
/// by what is created in the directory.
const OWNER_ONLY_DIR: PCWSTR = w!("D:P(A;OICI;FA;;;OW)");

/// The same for a file, without the inheritance flags.
const OWNER_ONLY_FILE: PCWSTR = w!("D:P(A;;FA;;;OW)");

/// The handle types that `GetFileType` distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandleType {
    /// A file, a directory, or a volume or a drive itself.
    Disk,
    /// A console, a serial port, `NUL`.
    Char,
    /// A pipe, a socket, or an unknown type, which is also what `GetFileType`
    /// reports when it fails.
    Other,
}

/// `file`'s handle as a `HANDLE`, open for as long as `file` is borrowed.
fn handle_of(file: &File) -> HANDLE {
    HANDLE(file.as_raw_handle())
}

fn handle_type(file: &File) -> HandleType {
    // SAFETY: `file` keeps its handle open for the length of the call, which
    // only queries it.
    let handle_type = unsafe { GetFileType(handle_of(file)) };
    if handle_type == FILE_TYPE_DISK {
        HandleType::Disk
    } else if handle_type == FILE_TYPE_CHAR {
        HandleType::Char
    } else {
        HandleType::Other
    }
}

/// The handle type is checked first: only a disk handle is sure to have the
/// information ([`FileInfo`]) that tells a file from a directory. A disk
/// handle that has none is to a volume or a drive itself.
pub fn file_kind(file: &File) -> io::Result<FileKind> {
    Ok(match handle_type(file) {
        HandleType::Disk => match FileInfo::of(file) {
            Ok(info) if info.is_dir() => FileKind::Directory,
            Ok(_) => FileKind::Regular,
            Err(_) => FileKind::Storage,
        },
        HandleType::Char => FileKind::CharDevice,
        HandleType::Other => FileKind::Other,
    })
}

/// From `GetFileInformationByHandle`.
pub struct FileInfo {
    /// Volume serial number and file index. Equal for two open files only if
    /// they are the same file; not guaranteed once either is closed.
    pub id: (u32, u64),
    /// Hard-link count: 1 for a file with a single name.
    pub links: u32,
    /// `FILE_ATTRIBUTE_*` flags.
    attributes: u32,
}

impl FileInfo {
    pub fn of(file: &File) -> io::Result<FileInfo> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `file` keeps its handle open for the length of the call,
        // and `info` is the structure that the call fills.
        unsafe { GetFileInformationByHandle(handle_of(file), &mut info) }?;
        Ok(FileInfo {
            id: (
                info.dwVolumeSerialNumber,
                u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
            ),
            links: info.nNumberOfLinks,
            attributes: info.dwFileAttributes,
        })
    }

    /// Doesn't follow a link at `path`. Opens it with no access rights and
    /// with backup semantics, which also works for a directory and for a file
    /// that another handle has open without sharing.
    pub fn at(path: &Path) -> io::Result<FileInfo> {
        let there = OpenOptions::new()
            .access_mode(0)
            .custom_flags((FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).0)
            .open(path)?;
        FileInfo::of(&there)
    }

    fn is_dir(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
    }

    /// Neither a directory nor a reparse point (a symlink, or anything else
    /// that stands for something elsewhere).
    pub fn is_regular(&self) -> bool {
        self.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT).0 == 0
    }
}

/// A security descriptor built from SDDL. Freed on drop.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: PCWSTR) -> io::Result<SecurityDescriptor> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is a NUL-terminated wide string (one of the
        // constants above), `descriptor` is where the call puts the
        // descriptor that it allocates, and its size isn't asked for.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }?;
        Ok(SecurityDescriptor(descriptor))
    }

    /// Attributes for creating something with this descriptor. They point to
    /// the descriptor, so must not be used after `self` is dropped. The
    /// handle that is created isn't inherited by child processes, like those
    /// that the standard library opens.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the pointer is to a descriptor that
        // `ConvertStringSecurityDescriptorToSecurityDescriptorW` allocated,
        // which is freed with `LocalFree`, once, and isn't used again.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// `path` made absolute, as a NUL-terminated wide string for the Windows API.
///
/// Unlike the standard library, this doesn't rewrite a path longer than
/// `MAX_PATH` into the form that has no such limit: creating something at
/// one fails, unless the system has long paths enabled.
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = std::path::absolute(path)?
        .as_os_str()
        .encode_wide()
        .collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path has a NUL in it",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Creates the directory `path` with owner-only access, inherited by what is
/// created in it. Errors if `path` exists, or if its parent doesn't.
fn create_private_dir(path: &Path) -> io::Result<()> {
    let path = wide(path)?;
    let descriptor = SecurityDescriptor::from_sddl(OWNER_ONLY_DIR)?;
    let attributes = descriptor.attributes();
    // SAFETY: `path` is a NUL-terminated wide string, and `attributes` has a
    // descriptor that is alive until this function returns. The call keeps
    // neither.
    unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&attributes)) }?;
    Ok(())
}

/// Like `std::fs::create_dir_all`, but each directory that it creates is
/// owner-only (see [`create_private_dir`]). Succeeds if `path` is already a
/// directory.
pub fn create_private_dirs(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match create_private_dir(path) {
        Ok(()) => return Ok(()),
        // A parent is missing.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) if path.is_dir() => return Ok(()),
        Err(e) => return Err(e),
    }
    match path.parent() {
        Some(parent) => create_private_dirs(parent)?,
        None => return Err(io::Error::other("it has no parent to create it in")),
    }
    match create_private_dir(path) {
        // Another run may have created it in the meantime.
        Err(_) if path.is_dir() => Ok(()),
        created => created,
    }
}

/// Opens `path` with `access` (`GENERIC_*` rights), creating it as
/// `disposition` says. A file that this creates is owner-only; an existing
/// one keeps the access that it had.
///
/// Shares read, write and delete, as the standard library does: a temp file
/// is renamed into place while it is open.
fn open_private(
    path: &Path,
    access: u32,
    disposition: FILE_CREATION_DISPOSITION,
) -> io::Result<File> {
    let path = wide(path)?;
    let descriptor = SecurityDescriptor::from_sddl(OWNER_ONLY_FILE)?;
    let attributes = descriptor.attributes();
    // SAFETY: `path` is a NUL-terminated wide string, and `attributes` has a
    // descriptor that is alive until this function returns. The call keeps
    // neither. No template file is given.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            Some(&attributes),
            disposition,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }?;
    // SAFETY: the handle is to a file that was just opened, and nothing else
    // has it to use or to close.
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

pub fn create_private_file(path: &Path) -> io::Result<File> {
    open_private(path, GENERIC_READ.0 | GENERIC_WRITE.0, CREATE_NEW)
}

pub fn open_or_create_private_file(path: &Path) -> io::Result<File> {
    open_private(path, GENERIC_WRITE.0, OPEN_ALWAYS)
}
