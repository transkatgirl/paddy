"""On-disk storage: contacts, contact cards, pre-shared keys, and key usage offsets.

Layout (rooted at ~/paddy, or $PADDY_HOME if set):

    <username>/card.json      optional contact card fields
    <username>/offsets.json   {"send": {keyname: next offset}, "recv": {keyname: next offset}}
    <username>/send/<keyname> sending (encryption) keys
    <username>/recv/<keyname> receiving (decryption) keys
"""

from __future__ import annotations

import contextlib
import copy
import fcntl
import json
import os
import re
import shutil
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO

from . import armor
from .errors import PaddyError

# Pads are split into cells; see CELL_SIZE and KEY_SIZE in src/lib.rs. A cell is
# spent once its first KEY_SIZE bytes (the MAC key) have been zeroed.
CELL_SIZE = 1024
MAC_KEY_SIZE = 32

# The core enables send offsets by default for pads larger than 8 MiB.
SEND_OFFSET_THRESHOLD_CELLS = 8 * 1024

KINDS = ("send", "recv")
KIND_LABELS = {"send": "sending", "recv": "receiving"}
STANDARD_FIELDS = ("Name", "AKA", "Pronouns", "Description")

_NAME_RE = re.compile(r"[a-z0-9]+")


def home() -> Path:
    return Path(os.environ.get("PADDY_HOME") or Path.home() / "paddy").expanduser()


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


@contextlib.contextmanager
def atomic_file(path: Path, *, discard: Callable[[Path], None] = os.unlink) -> Iterator[BinaryIO]:
    """Write a new file that only replaces `path` once complete, so readers never see a partial write.

    The temporary file is created on entry, so an unwritable destination fails before any work
    is done. If the write fails, the temporary file is removed with `discard` (use `wipe` for
    key material).
    """
    try:
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    except OSError as error:
        raise PaddyError(f"cannot write to {path}: {error.strerror}") from None
    try:
        with os.fdopen(fd, "wb") as file:
            yield file
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            discard(Path(tmp))
        raise


@contextlib.contextmanager
def key_lock(file: BinaryIO, path: Path, *, exclusive: bool) -> Iterator[None]:
    """Take the same advisory lock the core holds while it uses a pad, failing if it is busy."""
    try:
        fcntl.flock(file.fileno(), (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    except BlockingIOError:
        raise PaddyError(f"key is in use by another process: {path}") from None
    try:
        yield
    finally:
        fcntl.flock(file.fileno(), fcntl.LOCK_UN)


def wipe(path: Path) -> None:
    """Overwrite a key file with zeros, then delete it.

    This is best effort: copy-on-write filesystems and SSD wear levelling can keep old
    blocks around, which is why keys should be stored on an encrypted volume.
    """
    with open(path, "r+b") as file, key_lock(file, path, exclusive=True):
        remaining = os.fstat(file.fileno()).st_size
        zeros = memoryview(bytes(1 << 20))
        while remaining:
            remaining -= file.write(zeros[: min(remaining, len(zeros))])
        file.flush()
        os.fsync(file.fileno())
        os.unlink(path)


def copy_key(source: Path, destination: Path, *, armored: bool, checksum: bool) -> None:
    """Export a key to a new file (never overwriting), optionally ASCII-armored."""
    try:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise PaddyError(f"{destination} already exists; refusing to overwrite it") from None
    except OSError as error:
        raise PaddyError(f"cannot create {destination}: {error.strerror}") from None

    try:
        with os.fdopen(fd, "wb") as output, open(source, "rb") as key:
            with key_lock(key, source, exclusive=False):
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
        home().mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            self.path.mkdir(mode=0o700)
        except FileExistsError:
            raise PaddyError(f"contact already exists: {self.username}") from None
        for kind in KINDS:
            (self.path / kind).mkdir(mode=0o700)
        self.save_card(card)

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

    def require_no_key(self, kind: str, keyname: str) -> Path:
        """The path for a new key, which must not already exist."""
        path = self.key_path(kind, keyname)
        if path.exists():
            raise PaddyError(f"{self.username} already has a {KIND_LABELS[kind]} key named {keyname}")
        return path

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
        except json.JSONDecodeError as error:
            raise PaddyError(f"{self.offsets_path} is invalid: {error}") from None

        offsets: dict[str, dict[str, int]] = {kind: {} for kind in KINDS}
        for kind in KINDS:
            mapping = data.get(kind, {})
            if not isinstance(mapping, dict) or not all(
                isinstance(value, int) and value >= 0 for value in mapping.values()
            ):
                raise PaddyError(f"{self.offsets_path} is invalid: {kind!r} must map keynames to offsets")
            offsets[kind] = dict(mapping)
        return offsets

    @contextlib.contextmanager
    def _edit_offsets(self) -> Iterator[dict[str, dict[str, int]]]:
        """Read-modify-write offsets.json while holding a lock on the contact directory.

        The file is only rewritten if the offsets changed.
        """
        fd = os.open(self.path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            offsets = self.load_offsets()
            original = copy.deepcopy(offsets)
            yield offsets
            if offsets != original:
                text = json.dumps(offsets, indent=2, sort_keys=True) + "\n"
                with atomic_file(self.offsets_path) as file:
                    file.write(text.encode("utf-8"))
        finally:
            os.close(fd)

    def record_usage(self, kind: str, keyname: str, next_offset: int) -> None:
        """Track the high-water mark (in cells) of a key's usage."""
        with self._edit_offsets() as offsets:
            offsets[kind][keyname] = max(offsets[kind].get(keyname, 0), next_offset)

    def forget_usage(self, kind: str, keyname: str) -> None:
        with self._edit_offsets() as offsets:
            offsets[kind].pop(keyname, None)

    def rename_usage(self, kind: str, old: str, new: str) -> None:
        with self._edit_offsets() as offsets:
            if old in offsets[kind]:
                offsets[kind][new] = offsets[kind].pop(old)
