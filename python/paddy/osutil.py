"""What differs between POSIX and Windows: file locks, owner-only files and directories, renaming
without replacing, and keeping the terminal's Ctrl-C away from child processes.

On Windows, files and directories are made owner-only with a protected DACL, as the mode 0o700 or
0o600 does on POSIX. Locks are taken as the core's fs4 takes them (flock on POSIX, LockFileEx over
the whole file on Windows), so the two exclude each other.
"""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

WINDOWS = sys.platform == "win32"

# Without O_BINARY, Windows translates newlines in files opened with os.open.
O_BINARY = getattr(os, "O_BINARY", 0)
# File descriptors are already non-inheritable on POSIX (PEP 446); this makes the handle so too.
O_NOINHERIT = getattr(os, "O_NOINHERIT", 0)

DEFAULT_EDITOR = "notepad" if WINDOWS else "vi"
EOF_KEYS = "Ctrl-Z and Enter" if WINDOWS else "Ctrl-D on an empty line"

# Popen arguments that start a child where the terminal's Ctrl-C can't reach it, so that only this
# process decides whether the child stops (see interrupts). A detached Windows process has no
# console to receive Ctrl-C or Ctrl-Break from; its standard streams are pipes all the same.
SEPARATE_PROCESS_GROUP: dict[str, int] = (
    {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS}
    if WINDOWS
    else {"process_group": 0}
)


def executable(name: str) -> str:
    return f"{name}.exe" if WINDOWS else name


def lock(fd: int, *, exclusive: bool, blocking: bool) -> None:
    """Lock a whole file. Raises BlockingIOError if `blocking` is false and another process holds a
    conflicting lock.

    Windows locks are mandatory: while one is held, other processes can't read (exclusive) or write
    (either kind) the file through their own handles.
    """
    if not WINDOWS:
        import fcntl

        operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(fd, operation if blocking else operation | fcntl.LOCK_NB)
        return

    flags = (_LOCKFILE_EXCLUSIVE_LOCK if exclusive else 0) | (0 if blocking else _LOCKFILE_FAIL_IMMEDIATELY)
    overlapped = _OVERLAPPED()
    if not _LockFileEx(msvcrt.get_osfhandle(fd), flags, 0, _WHOLE_FILE, _WHOLE_FILE, ctypes.byref(overlapped)):
        code = ctypes.get_last_error()
        if code == _ERROR_LOCK_VIOLATION:
            raise BlockingIOError("the file is locked by another process")
        raise _error(code)


def unlock(fd: int) -> None:
    if not WINDOWS:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)
        return

    if not _UnlockFile(msvcrt.get_osfhandle(fd), 0, 0, _WHOLE_FILE, _WHOLE_FILE):
        raise _error(ctypes.get_last_error())


def make_private_dir(path: Path) -> None:
    """Create a directory that only its owner can access. Raises FileExistsError if there is one."""
    if not WINDOWS:
        os.mkdir(path, 0o700)
        return

    with _security_attributes(_OWNER_ONLY_DIR) as attributes:
        if not _CreateDirectoryW(str(path), ctypes.byref(attributes)):
            raise _error(ctypes.get_last_error(), path)


def make_private_dirs(path: Path) -> None:
    """Create a private directory unless there is one, and any parents it lacks (which are created
    as mkdir -p would)."""
    if path.is_dir():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        make_private_dir(path)
    except FileExistsError:
        if not path.is_dir():
            raise


def create_private_file(path: Path) -> int:
    """Create a new file that only its owner can access, open for reading and writing in binary
    mode. Raises FileExistsError if anything is there, a dangling symbolic link included."""
    if not WINDOWS:
        return os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | O_BINARY, 0o600)

    with _security_attributes(_OWNER_ONLY_FILE) as attributes:
        handle = _CreateFileW(
            str(path),
            _GENERIC_READ | _GENERIC_WRITE,
            # As Python shares files it opens, plus deletion, so a temporary file can be renamed.
            _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
            ctypes.byref(attributes),
            _CREATE_NEW,
            _FILE_ATTRIBUTE_NORMAL,
            None,
        )
    if handle == _INVALID_HANDLE_VALUE:
        raise _error(ctypes.get_last_error(), path)
    try:
        return msvcrt.open_osfhandle(handle, 0)  # 0: read and write, in binary mode
    except BaseException:
        _CloseHandle(handle)
        raise


def create_private_temp_file(directory: Path, prefix: str, suffix: str) -> tuple[int, Path]:
    """Like tempfile.mkstemp, but owner-only on Windows too (see create_private_file)."""
    for _ in range(100):
        path = directory / f"{prefix}{secrets.token_hex(6)}{suffix}"
        try:
            return create_private_file(path), path
        except FileExistsError:
            continue
    raise FileExistsError(f"no unused temporary file name in {directory}")


def create_private_temp_dir(directory: Path, prefix: str, suffix: str) -> Path:
    """Like tempfile.mkdtemp, but owner-only on Windows too (see make_private_dir)."""
    for _ in range(100):
        path = directory / f"{prefix}{secrets.token_hex(6)}{suffix}"
        try:
            make_private_dir(path)
            return path
        except FileExistsError:
            continue
    raise FileExistsError(f"no unused temporary directory name in {directory}")


def rename_no_replace(source: Path, destination: Path) -> None:
    """Rename a file, raising FileExistsError if anything is at `destination` (where os.rename
    would replace it on POSIX). If this raises, the file is still at `source` alone.

    Windows renames this way already. On POSIX, the file is hard-linked to its new name, which
    fails if the name is taken, and then unlinked from its old one. Filesystems without hard links
    (FAT, say) fall back to checking before renaming, which leaves a moment in which another
    process could take the name.
    """
    if WINDOWS:
        os.rename(source, destination)
        return

    try:
        os.link(source, destination)
    except FileExistsError:
        raise
    except OSError:
        if os.path.lexists(destination):
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(destination)) from None
        os.rename(source, destination)
        return

    try:
        os.unlink(source)
    except BaseException:
        os.unlink(destination)
        raise


if WINDOWS:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    # A protected DACL (one that inherits nothing from the parent) with a single entry: full access
    # for the owner, which a directory's contents inherit.
    _OWNER_ONLY_DIR = "D:P(A;OICI;FA;;;OW)"
    _OWNER_ONLY_FILE = "D:P(A;;FA;;;OW)"
    _SDDL_REVISION_1 = 1

    _LOCKFILE_FAIL_IMMEDIATELY = 0x1
    _LOCKFILE_EXCLUSIVE_LOCK = 0x2
    _WHOLE_FILE = 0xFFFFFFFF  # both halves of the length, as fs4 locks it
    _ERROR_LOCK_VIOLATION = 33

    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _FILE_SHARE_READ = 0x1
    _FILE_SHARE_WRITE = 0x2
    _FILE_SHARE_DELETE = 0x4
    _CREATE_NEW = 1
    _FILE_ATTRIBUTE_NORMAL = 0x80
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    def _function(library, name, restype, *argtypes):
        function = getattr(library, name)
        function.restype = restype
        function.argtypes = argtypes
        return function

    _LockFileEx = _function(
        _kernel32, "LockFileEx", wintypes.BOOL,
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    )
    _UnlockFile = _function(
        _kernel32, "UnlockFile", wintypes.BOOL,
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
    )
    _CreateDirectoryW = _function(
        _kernel32, "CreateDirectoryW", wintypes.BOOL, wintypes.LPCWSTR, ctypes.POINTER(_SECURITY_ATTRIBUTES)
    )
    _CreateFileW = _function(
        _kernel32, "CreateFileW", wintypes.HANDLE,
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    _CloseHandle = _function(_kernel32, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
    _LocalFree = _function(_kernel32, "LocalFree", ctypes.c_void_p, ctypes.c_void_p)
    _ConvertStringSecurityDescriptorToSecurityDescriptorW = _function(
        _advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW", wintypes.BOOL,
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG),
    )

    def _error(code: int, path: Path | None = None) -> OSError:
        # Given a Windows error code, OSError picks the matching subclass (FileExistsError, ...).
        return OSError(0, ctypes.FormatError(code), None if path is None else str(path), code)

    @contextlib.contextmanager
    def _security_attributes(sddl: str) -> Iterator[_SECURITY_ATTRIBUTES]:
        descriptor = ctypes.c_void_p()
        if not _ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SDDL_REVISION_1, ctypes.byref(descriptor), None
        ):
            raise _error(ctypes.get_last_error())
        try:
            yield _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), descriptor, False)
        finally:
            _LocalFree(descriptor)
