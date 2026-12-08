"""What differs between POSIX and Windows: renaming without replacing, and keeping the terminal's
Ctrl-C away from child processes.

File locks and owner-only files and directories are left to filelock and oschmod (see store).
"""

from __future__ import annotations

import errno
import os
import subprocess
import sys
from pathlib import Path

WINDOWS = sys.platform == "win32"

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

