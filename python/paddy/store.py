"""On-disk storage: contacts, contact cards, pre-shared keys, and key usage offsets.

Layout (rooted at ~/paddy, or $PADDY_HOME if set):

    CACHEDIR.TAG              asks backup software to leave all of this out (see tag_home)
    <username>/card.json      optional contact card fields
    <username>/offsets.json   {"send": {keyname: next offset}, "recv": {keyname: next offset}}
    <username>/.lock          locked while offsets.json is read, changed and written
    <username>/send/<keyname> sending (encryption) keys
    <username>/recv/<keyname> receiving (decryption) keys
"""

from __future__ import annotations

import contextlib
import copy
import errno
import itertools
import json
import os
import re
import secrets
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO

import oschmod
from filelock import FileLock, lock_descriptor, unlock_descriptor

from . import armor, interrupts, osutil
from .errors import PaddyError, warn

# Pads are split into cells; see CELL_SIZE and KEY_SIZE in src/lib.rs. A cell is
# spent once its first KEY_SIZE bytes (the MAC key) have been zeroed.
CELL_SIZE = 1024
MAC_KEY_SIZE = 32

# The core counts cells in a u32, so it uses at most this many of a key (see Pad::len in src/lib.rs).
MAX_KEY_CELLS = (1 << 32) - 1
MAX_KEY_SIZE = MAX_KEY_CELLS * CELL_SIZE

# The core enables send offsets by default for pads larger than 8 MiB.
SEND_OFFSET_THRESHOLD_CELLS = 8 * 1024

KINDS = ("send", "recv")
KIND_LABELS = {"send": "sending", "recv": "receiving"}
STANDARD_FIELDS = ("Name", "AKA", "Pronouns", "Description")

_NAME_RE = re.compile(r"[a-z0-9]+")

# Modes of files and directories that only their owner can access. oschmod creates them with the
# mode already set, so they are never more open than this, even briefly; on Windows, it gives them a
# protected DACL with the matching entries instead.
PRIVATE_FILE = 0o600
PRIVATE_DIR = 0o700

# How many keys Contact.delete has open and locked at once: well under the number of files that a
# process may have open, which is as low as 256 by default (on macOS).
_ERASE_BATCH = 32

# A cache directory tag (https://bford.info/cachedir/). Backup software that honors it leaves out
# the directory it is in: borg, restic and GNU tar do with --exclude-caches.
CACHEDIR_TAG = "CACHEDIR.TAG"
_CACHEDIR_TAG_TEXT = b"""\
Signature: 8a477f597d28d172789f06886806bc55
# This file was created by Paddy, which keeps one-time pads in this directory.
# It asks backup software to leave the directory out: restoring a key from a
# backup brings back pad that has already been used, and using pad twice
# breaks the encryption. For information about cache directory tags, see
# https://bford.info/cachedir/
"""


def home() -> Path:
    return Path(os.environ.get("PADDY_HOME") or Path.home() / "paddy").expanduser()


def make_home() -> Path:
    """Create the data directory unless there is one, and tag it (see tag_home)."""
    root = home()
    created = make_private_dirs(root)
    # A directory that PADDY_HOME names, but that was there already, may hold more than Paddy's
    # data, which the tag would leave out of backups too.
    if created or not os.environ.get("PADDY_HOME"):
        tag_home(root)
    return root


def tag_home(root: Path) -> None:
    """Ask backup software to leave out the data directory, unless it has been asked already."""
    if not (root / CACHEDIR_TAG).exists():
        with atomic_file(root / CACHEDIR_TAG) as file:
            file.write(_CACHEDIR_TAG_TEXT)


def is_valid_name(value: str) -> bool:
    return _NAME_RE.fullmatch(value) is not None


def validate_name(value: str, what: str) -> str:
    if not is_valid_name(value):
        raise PaddyError(f"invalid {what} {value!r}: must be lowercase alphanumeric (a-z, 0-9)")
    return value


def format_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024:
            return f"{size} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TiB"


def parse_card(data: object) -> dict[str, str]:
    """Validate a decoded card.json, dropping empty fields and normalizing standard field names."""
    if not isinstance(data, dict):
        raise PaddyError("a card must be a JSON object mapping field names to text")

    canonical = {field.casefold(): field for field in STANDARD_FIELDS}
    fields: dict[str, str] = {}
    for key, value in data.items():
        name = canonical.get(key.strip().casefold(), key.strip())
        if not name:
            raise PaddyError("card field names must not be empty")
        if value is None:
            continue
        if not isinstance(value, str):
            raise PaddyError(f"card field {name!r} must be a string")
        if name in fields:
            raise PaddyError(f"card field {name!r} appears more than once")
        if value.strip():
            fields[name] = value

    ordered = {field: fields.pop(field) for field in STANDARD_FIELDS if field in fields}
    ordered.update(fields)
    return ordered


def make_private_dirs(path: Path) -> bool:
    """Create a private directory unless there is one, and any parents it lacks (which are created
    as mkdir -p would). Returns whether it created the directory."""
    if path.is_dir():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        oschmod.mkdir(path, PRIVATE_DIR)
    except FileExistsError:
        if not path.is_dir():
            raise
        return False
    return True


def _create_temporary[T](
    directory: Path, prefix: str, suffix: str, create: Callable[[Path], T]
) -> tuple[T, Path]:
    """Create a file or directory under an unused random name in `directory`, as tempfile does.
    `create` makes it, raising FileExistsError if the name is taken."""
    for _ in range(100):
        path = directory / f"{prefix}{secrets.token_hex(6)}{suffix}"
        try:
            return create(path), path
        except FileExistsError:
            continue
    raise FileExistsError(errno.EEXIST, "no unused temporary name", str(directory))


def create_unique_file(directory: Path, prefix: str, suffix: str) -> tuple[BinaryIO, Path]:
    """Create a new file that only its owner can access under an unused random name in
    `directory`, and open it for writing."""
    return _create_temporary(
        directory, prefix, suffix, lambda name: oschmod.open_new(name, "xb", PRIVATE_FILE)
    )


def move_new_file(source: Path, destination: Path) -> None:
    """Move a file to `destination`, which is never overwritten: if anything is there, the file
    stays at `source` and PaddyError is raised."""
    # Not cut short between the steps of the move, after which wiping `source` on the way out
    # would erase the file at `destination` too.
    with interrupts.deferred(None):
        try:
            osutil.rename_no_replace(source, destination)
        except FileExistsError:
            raise PaddyError(f"{destination} already exists; refusing to overwrite it") from None


@contextlib.contextmanager
def atomic_file(
    path: Path, *, discard: Callable[[Path], None] = os.unlink, replace: bool = True, keep: bool = False
) -> Iterator[BinaryIO]:
    """Write a new file that only replaces `path` once complete, so readers never see a partial write.

    The temporary file is created on entry, so an unwritable destination fails before any work
    is done. If the write fails, the temporary file is removed with `discard` (use `wipe` for
    key material). With `replace` false, a file that has appeared at `path` meanwhile is never
    replaced; PaddyError is raised instead.

    With `keep` true, a file that is complete but can't be moved to `path` (where a locked file is
    in the way, say) is left under its temporary name, which the PaddyError raised gives. Use it
    for what can't be made again.
    """
    try:
        file, tmp = create_unique_file(path.parent, f".{path.name}.", ".tmp")
    except OSError as error:
        raise PaddyError(f"cannot write to {path}: {error.strerror}") from None
    complete = False
    try:
        with file:
            yield file
            file.flush()
            os.fsync(file.fileno())
        complete = True
        if replace:
            os.replace(tmp, path)
        else:
            move_new_file(tmp, path)
    except BaseException as error:
        if keep and complete and isinstance(error, OSError):
            raise PaddyError(
                f"cannot save the result as {path} ({error.strerror or error}); it was kept as {tmp} instead"
            ) from None
        with contextlib.suppress(FileNotFoundError):
            discard(tmp)
        raise


@contextlib.contextmanager
def private_staging_dir(parent: Path) -> Iterator[Path]:
    """A new directory in `parent` that only its owner can access, to make key files in before
    they are moved into place. Files still in it when it is removed are wiped."""
    try:
        _, path = _create_temporary(parent, ".paddy-", ".tmp", lambda name: oschmod.mkdir(name, PRIVATE_DIR))
    except OSError as error:
        raise PaddyError(f"cannot write to {parent}: {error.strerror or error}") from None
    try:
        yield path
    finally:
        for entry in path.iterdir():
            wipe(entry)
        path.rmdir()


@contextlib.contextmanager
def key_lock(file: BinaryIO, path: Path) -> Iterator[None]:
    """Lock a key against the core, which locks it while it uses the pad, failing if it is busy.

    The lock is exclusive even to read the key, as filelock has no shared locks. On POSIX it is the
    core's own: flock over the whole file. On Windows, filelock locks the first byte, which
    the core's lock over the whole file overlaps, so the two exclude each other all the same.
    """
    if not lock_descriptor(file.fileno(), blocking=False):
        raise PaddyError(f"key is in use by another process: {path}")
    try:
        yield
    finally:
        unlock_descriptor(file.fileno())


def wipe(path: Path) -> None:
    """Overwrite a key file with zeros, then delete it. Ctrl-C doesn't cut this short.

    This is best effort: copy-on-write filesystems and SSD wear levelling can keep old
    blocks around, which is why keys should be stored on an encrypted volume.
    """
    with interrupts.deferred(f"erasing {path}: finishing first, so that none of the key is left behind"):
        with open(path, "r+b") as file, key_lock(file, path):
            _erase(file)
        # Once closed, as Windows can't delete an open file. A process that opens it meanwhile
        # finds zeros, which the core treats as used pad.
        os.unlink(path)


def _erase(file: BinaryIO) -> None:
    """Overwrite an open file with zeros, through to the disk."""
    remaining = os.fstat(file.fileno()).st_size
    zeros = memoryview(bytes(1 << 20))
    file.seek(0)
    while remaining:
        remaining -= file.write(zeros[: min(remaining, len(zeros))])
    file.flush()
    os.fsync(file.fileno())


def copy_key(source: Path, destination: Path, *, armored: bool, checksum: bool) -> None:
    """Export a key to a new file (never overwriting), optionally ASCII-armored."""
    try:
        output = oschmod.open_new(destination, "xb", PRIVATE_FILE)
    except FileExistsError:
        raise PaddyError(f"{destination} already exists; refusing to overwrite it") from None
    except OSError as error:
        raise PaddyError(f"cannot create {destination}: {error.strerror}") from None

    try:
        with output, open(source, "rb") as key:
            with key_lock(key, source):
                if armored:
                    armor.encode(key, output, armor.KEY, checksum=checksum)
                else:
                    shutil.copyfileobj(key, output, 1 << 20)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        wipe(destination)
        raise


class Contact:
    def __init__(self, username: str) -> None:
        self.username = validate_name(username, "username")
        self.path = home() / username

    @classmethod
    def all(cls) -> list[Contact]:
        root = home()
        if not root.is_dir():
            return []
        return [
            cls(entry.name)
            for entry in sorted(root.iterdir())
            if entry.is_dir() and is_valid_name(entry.name)
        ]

    @property
    def card_path(self) -> Path:
        return self.path / "card.json"

    @property
    def offsets_path(self) -> Path:
        return self.path / "offsets.json"

    def exists(self) -> bool:
        return self.path.is_dir()

    def require(self) -> Contact:
        if not self.exists():
            raise PaddyError(f"no such contact: {self.username}")
        return self

    def require_absent(self) -> Contact:
        if self.path.exists():
            raise PaddyError(f"contact already exists: {self.username}")
        return self

    def create(self, card: dict[str, str]) -> None:
        make_home()
        try:
            oschmod.mkdir(self.path, PRIVATE_DIR)
        except FileExistsError:
            raise PaddyError(f"contact already exists: {self.username}") from None
        self.save_card(card)

    def delete(self) -> None:
        """Delete the contact, securely erasing its keys first.

        Every file in its key directories is erased, including temporary files left behind by an
        import or generation that was killed. Each is first checked for use by another process,
        which stops the deletion before anything is lost. They are then locked and erased a batch
        at a time (see _ERASE_BATCH): all of a batch are locked before any of it is erased, so a
        contact with no more keys than that is erased entirely or not at all.
        """
        paths = [
            path
            for kind in KINDS
            for root, _, names in os.walk(self.path / kind)
            for path in (Path(root) / name for name in names)
            if path.is_file()
        ]
        with interrupts.deferred(f"deleting {self.username}: finishing first, so that no key is left half erased"):
            for path in paths:
                with open(path, "r+b") as file, key_lock(file, path):
                    pass
            for batch in itertools.batched(paths, _ERASE_BATCH):
                with contextlib.ExitStack() as stack:
                    files = []
                    for path in batch:
                        file = stack.enter_context(open(path, "r+b"))
                        stack.enter_context(key_lock(file, path))
                        files.append(file)
                    for file in files:
                        _erase(file)
            # Every key is closed by now, as Windows can't delete an open file.
            shutil.rmtree(self.path)

    # -- card ---------------------------------------------------------------------------

    def load_card(self) -> dict[str, str]:
        try:
            return parse_card(json.loads(self.card_path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            return {}
        except (json.JSONDecodeError, PaddyError) as error:
            raise PaddyError(f"{self.card_path} is invalid: {error}") from None

    def save_card(self, card: dict[str, str]) -> None:
        text = json.dumps(parse_card(card), indent=2, ensure_ascii=False) + "\n"
        with atomic_file(self.card_path) as file:
            file.write(text.encode("utf-8"))

    # -- keys ---------------------------------------------------------------------------

    def key_path(self, kind: str, keyname: str) -> Path:
        return self.path / kind / validate_name(keyname, "keyname")

    def has_key(self, kind: str, keyname: str) -> bool:
        return self.key_path(kind, keyname).is_file()

    def require_key(self, kind: str, keyname: str) -> Path:
        """The path of an existing key."""
        path = self.key_path(kind, keyname)
        if not path.is_file():
            other = "recv" if kind == "send" else "send"
            hint = f" (it has a {KIND_LABELS[other]} key with that name)" if self.has_key(other, keyname) else ""
            raise PaddyError(f"{self.username} has no {KIND_LABELS[kind]} key named {keyname}{hint}")
        return path

    def new_key_path(self, kind: str, keyname: str) -> Path:
        """Claim the path for a new key, which must not already exist.

        Creates the key's directory, and forgets any usage still recorded under its name from
        an earlier key, which would otherwise be attributed to the new one. Also tags the data
        directory, in case it was made before Paddy tagged it (see make_home).
        """
        path = self.key_path(kind, keyname)
        if path.exists():
            raise PaddyError(f"{self.username} already has a {KIND_LABELS[kind]} key named {keyname}")
        make_home()
        with contextlib.suppress(FileExistsError):
            oschmod.mkdir(path.parent, PRIVATE_DIR)
        self._forget_usage(kind, keyname)
        return path

    def rename_key(self, kind: str, old: str, new: str) -> None:
        move_new_file(self.key_path(kind, old), self.new_key_path(kind, new))
        self._rename_usage(kind, old, new)

    def delete_key(self, kind: str, keyname: str) -> None:
        """Securely erase a key."""
        wipe(self.key_path(kind, keyname))
        self._forget_usage(kind, keyname)

    def require_any_key(self, kinds: tuple[str, ...], keyname: str) -> list[str]:
        """Which of `kinds` have a key named `keyname`; at least one must."""
        found = [kind for kind in kinds if self.has_key(kind, keyname)]
        if not found:
            labels = " or ".join(KIND_LABELS[kind] for kind in kinds)
            raise PaddyError(f"{self.username} has no {labels} key named {keyname}")
        return found

    def keys(self, kind: str) -> list[str]:
        directory = self.path / kind
        if not directory.is_dir():
            return []
        return sorted(
            entry.name for entry in directory.iterdir() if entry.is_file() and is_valid_name(entry.name)
        )

    def key_counts(self) -> tuple[int, int]:
        return len(self.keys("send")), len(self.keys("recv"))

    # -- usage offsets ------------------------------------------------------------------

    def load_offsets(self) -> dict[str, dict[str, int]]:
        try:
            data = json.loads(self.offsets_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            data = {}
        except ValueError as error:  # not JSON, or not UTF-8
            raise PaddyError(f"{self.offsets_path} is invalid: {error}") from None
        if not isinstance(data, dict):
            raise PaddyError(f"{self.offsets_path} is invalid: it must be a JSON object")

        offsets: dict[str, dict[str, int]] = {}
        for kind in KINDS:
            mapping = data.get(kind, {})
            if not isinstance(mapping, dict) or not all(
                isinstance(value, int) and value >= 0 for value in mapping.values()
            ):
                raise PaddyError(f"{self.offsets_path} is invalid: {kind!r} must map keynames to offsets")
            offsets[kind] = mapping
        return offsets

    def _locked(self) -> FileLock:
        """The contact's lock, which waits for it if need be when entered.

        It is a lock file rather than the directory itself, which Windows can't open.
        """
        return FileLock(self.path / ".lock", mode=PRIVATE_FILE)

    @contextlib.contextmanager
    def _edit_offsets(self) -> Iterator[dict[str, dict[str, int]]]:
        """Read-modify-write offsets.json while holding the contact's lock.

        The file is only rewritten if the offsets changed. One that is invalid is replaced, with a
        warning: it only remembers usage for `paddy keys` to show, which the keys' next uses
        record again, so nothing waits for it to be repaired.
        """
        with self._locked():
            invalid: PaddyError | None = None
            try:
                offsets = self.load_offsets()
            except PaddyError as error:
                invalid = error
                offsets = {kind: {} for kind in KINDS}
            original = None if invalid else copy.deepcopy(offsets)
            yield offsets
            if offsets != original:
                text = json.dumps(offsets, indent=2, sort_keys=True) + "\n"
                with atomic_file(self.offsets_path) as file:
                    file.write(text.encode("utf-8"))
                if invalid:
                    warn(f"{invalid}; it was replaced, and the usage it recorded for {self.username}'s keys is lost")

    def record_usage(self, kind: str, keyname: str, next_offset: int) -> None:
        """Track the high-water mark (in cells) of a key's usage."""
        with self._edit_offsets() as offsets:
            offsets[kind][keyname] = max(offsets[kind].get(keyname, 0), next_offset)

    def _update_usage(self, update: Callable[[dict[str, dict[str, int]]], object]) -> None:
        """Change the usage recorded for keys, to go with a change to the keys themselves. A
        failure only warrants a warning: nothing depends on the record (see _edit_offsets), and a
        key that has been erased or renamed stays that way."""
        try:
            with self._edit_offsets() as offsets:
                update(offsets)
        except (PaddyError, OSError) as error:
            warn(f"the usage recorded for {self.username}'s keys could not be updated: {error}")

    def _forget_usage(self, kind: str, keyname: str) -> None:
        self._update_usage(lambda offsets: offsets[kind].pop(keyname, None))

    def _rename_usage(self, kind: str, old: str, new: str) -> None:
        def rename(offsets: dict[str, dict[str, int]]) -> None:
            if old in offsets[kind]:
                offsets[kind][new] = offsets[kind].pop(old)

        self._update_usage(rename)
