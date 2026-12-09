"""Command-line interface: contact and key management around the core paddy binary."""

from __future__ import annotations

import argparse
import contextlib
import io
import itertools
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

import oschmod

from . import armor, core, interrupts, osutil
from .errors import CoreFailure, PaddyError, warn
from .store import (
    CELL_SIZE,
    KIND_LABELS,
    KINDS,
    MAX_KEY_SIZE,
    PRIVATE_FILE,
    SEND_OFFSET_THRESHOLD_CELLS,
    STANDARD_FIELDS,
    Contact,
    atomic_file,
    copy_key,
    create_unique_file,
    format_size,
    is_valid_name,
    move_new_file,
    parse_card,
    private_staging_dir,
    wipe,
)

MiB = 1 << 20
_SIZE_RE = re.compile(r"(\d+)\s*(?:([kmgt])(?:i?b)?)?", re.IGNORECASE)
_SIZE_UNITS = {None: MiB, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}
_U32_MAX = (1 << 32) - 1
# The core generates keys in whole MiB.
MAX_KEY_MIB = MAX_KEY_SIZE // MiB


# -- helpers --------------------------------------------------------------------------


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def ask(question: str) -> str:
    try:
        return input(question).strip()
    except EOFError:
        print()
        raise PaddyError("aborted") from None


def confirm(question: str, *, assume_yes: bool = False, default: bool = False) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        raise PaddyError("confirmation required; re-run with --yes")
    answer = ask(f"{question} [{'Y/n' if default else 'y/N'}] ").lower()
    return answer in ("y", "yes") if answer else default


def parse_ref(text: str) -> tuple[str, str] | None:
    username, separator, keyname = text.partition(":")
    if separator and is_valid_name(username) and is_valid_name(keyname):
        return username, keyname
    return None


def looks_like_ref(text: str) -> bool:
    """Whether `text`, which isn't a valid username:keyname, was probably meant as one rather than
    as a path: it has a colon, and no directory separator."""
    head, separator, _ = text.partition(":")
    if not separator or any(sep in text for sep in (os.sep, os.altsep) if sep):
        return False
    # On Windows, C:key is a path on drive C.
    return not (osutil.WINDOWS and len(head) == 1 and head.isalpha())


def parse_size(text: str) -> int:
    """Parse a size such as 512K, 8M, 8MiB or 1G; plain numbers are MiB."""
    match = _SIZE_RE.fullmatch(text.strip())
    if not match or int(match[1]) == 0:
        raise argparse.ArgumentTypeError(f"invalid size {text!r} (examples: 512K, 8M, 1G; plain numbers are MiB)")
    return int(match[1]) * _SIZE_UNITS[match[2] and match[2].lower()]


def key_size(text: str) -> int:
    """Key size argument, in whole MiB (the unit the core generates in)."""
    size = parse_size(text)
    if size % MiB:
        raise argparse.ArgumentTypeError(f"invalid key size {text!r}: must be a whole number of MiB")
    if size > MAX_KEY_MIB * MiB:
        raise argparse.ArgumentTypeError(
            f"invalid key size {text!r}: keys can be at most {MAX_KEY_MIB}M ({format_size(MAX_KEY_MIB * MiB)}), "
            "the most the core can use"
        )
    return size // MiB


def sample_size(text: str) -> int | None:
    if text.strip().lower() == "all":
        return None
    size = parse_size(text)
    if size < CELL_SIZE:
        raise argparse.ArgumentTypeError("the sample size must be at least 1K")
    return size


def min_length(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        value = 0
    if not 1 <= value <= _U32_MAX:
        raise argparse.ArgumentTypeError(f"invalid length {text!r}: must be a number of bytes from 1 to {_U32_MAX}")
    return value


def checksum_enabled(args: argparse.Namespace) -> bool:
    if args.checksum is None:
        return args.checksum_default
    if not args.armor:
        raise PaddyError("--checksum/--no-checksum only apply to armored output (--armor)")
    return args.checksum


def print_table(rows: list[tuple[str, ...]], *, right_aligned: tuple[int, ...] = (), indent: str = "") -> None:
    widths = [max(len(row[column]) for row in rows) for column in range(len(rows[0]))]
    for row in rows:
        cells = [
            cell.rjust(width) if column in right_aligned else cell.ljust(width)
            for column, (cell, width) in enumerate(zip(row, widths))
        ]
        print(indent + "  ".join(cells).rstrip())


def run_editor(path: str) -> None:
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or osutil.DEFAULT_EDITOR
    # On Windows, the variable is a cmd command line, where backslashes in paths aren't escapes.
    command: str | list[str] = f'{editor} "{path}"' if osutil.WINDOWS else [*shlex.split(editor), path]
    try:
        # Ctrl-C in the editor is the editor's business.
        with interrupts.ignored():
            status = subprocess.run(command, shell=osutil.WINDOWS).returncode
    except FileNotFoundError:
        raise PaddyError(f"editor not found: {editor!r} (set $VISUAL or $EDITOR)") from None
    if status != 0:
        raise PaddyError(f"editor exited with status {status}; the card was left unchanged")


def read_input(path: str | None) -> bytes:
    if path in (None, "-"):
        if sys.stdin.isatty():
            warn(f"reading from stdin; press {osutil.EOF_KEYS} when done")
        return sys.stdin.buffer.read()
    try:
        return Path(path).read_bytes()
    except OSError as error:
        raise PaddyError(f"cannot read {path}: {error.strerror}") from None


@contextlib.contextmanager
def output_to(path: str | None) -> Iterator[BinaryIO]:
    """Where a result goes: stdout, a named pipe or device that is written to as it is, or a file
    that is only replaced once the result is ready.

    Destinations are checked before any work is done, because encrypting or decrypting spends pad
    material for good: failing to save the result afterwards would lose it. For the same reason, a
    result that is complete but can't replace the file is kept beside it (see atomic_file).

    What is yielded may be a terminal, which the caller has to check for.
    """
    # Standard output under another name (/dev/stdout, say) is told from the name: when it has been
    # redirected to a file, the name's stat is that of a regular file, which would be replaced.
    if path is None or path == "-" or names_stdout(path):
        yield sys.stdout.buffer
        sys.stdout.buffer.flush()
        return
    destination = Path(path)
    if destination.is_dir():
        raise PaddyError(f"{destination} is a directory")
    try:
        mode = destination.stat().st_mode
    except OSError:
        mode = None  # nothing is there yet, which makes it a new file
    if mode is None or stat.S_ISREG(mode):
        with atomic_file(destination, keep=True) as file:
            yield file
        return

    # Replacing a named pipe or a device (/dev/null, say) would put a regular file in its place.
    # Opened before any work is done, like a file: a named pipe waits here for a reader.
    if not (stat.S_ISFIFO(mode) or stat.S_ISCHR(mode)):
        raise PaddyError(f"cannot write to {destination}: it is not a file, a named pipe or a character device")
    try:
        file = open(destination, "wb")
    except OSError as error:
        raise PaddyError(f"cannot write to {destination}: {error.strerror}") from None
    with file:
        yield file
        file.flush()


# Characters that a terminal acts on rather than shows: the C0 controls but tab and line breaks, DEL,
# and the C1 controls.
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def is_text(data: bytes) -> bool:
    """Whether a terminal shows `data` as it is: UTF-8, with no control characters but tabs and line
    breaks."""
    try:
        return _CONTROL_CHARACTERS.search(data.decode("utf-8")) is None
    except UnicodeDecodeError:
        return False


@contextlib.contextmanager
def data_output(path: str | None) -> Iterator[Callable[[bytes], object]]:
    """Where `decrypt` writes the data, all of it in one call: as output_to, except that a terminal
    (standard output, or one that -o names) is only shown text.

    Anything else would be garbled on the screen, and lost for good, as its pad is erased before it
    is written. So it is saved to a new file in the current directory instead. Like output_to's
    files, that file is created before any work is done, and it is removed again if the data turns
    out to be text.
    """
    with output_to(path) as output:
        if not output.isatty():
            yield output.write
            return

        try:
            file, saved_as = create_unique_file(Path(), "paddy-decrypted-", ".bin")
        except OSError as error:
            raise PaddyError(
                "cannot create a file in the current directory to save the data in, in case it isn't text "
                f"({error.strerror or error}); give an output file with -o"
            ) from None
        saved = False

        def write(data: bytes) -> None:
            nonlocal saved
            if is_text(data):
                output.write(data)
                output.flush()
                return
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            saved = True

        try:
            with file:
                yield write
        finally:
            # Closed first, as Windows can't delete an open file.
            if not saved:
                os.unlink(saved_as)
        if saved:
            warn(f"the data isn't text, so it was saved to {saved_as} instead of being shown")


@dataclass
class KeyTarget:
    path: Path
    ref: tuple[Contact, str] | None = None  # (contact, keyname), for keys referred to by name


def key_file(spec: str) -> Path:
    """A key given by file path, rather than as a username:keyname reference."""
    path = Path(spec)
    if not path.is_file():
        hint = " (key references look like username:keyname, in lowercase alphanumerics)" if ":" in spec else ""
        raise PaddyError(f"no such key file: {spec}{hint}")
    return path


def resolve_key(spec: str, kind: str) -> KeyTarget:
    """Resolve a username:keyname reference or a raw key file path."""
    if ref := parse_ref(spec):
        username, keyname = ref
        contact = Contact(username).require()
        return KeyTarget(contact.require_key(kind, keyname), (contact, keyname))

    path = key_file(spec)
    if armor.is_armored_file(path):
        # Spent cells are erased in place, so the pad must be used in its raw form.
        raise PaddyError(f"{spec} is an armored key; import it with `paddy keys USERNAME import` first")
    if armor.is_text_file(path):
        # Used as a pad, text would give away the message that it encrypts.
        raise PaddyError(f"{spec} starts with text, so it isn't a key: a key is random bytes")
    return KeyTarget(path)


@contextlib.contextmanager
def key_source(spec: str) -> Iterator[BinaryIO]:
    """What `keys import` reads a key from: a file, a pipe, or standard input (`-`).

    Character devices are refused, except a terminal to paste an armored key into: they never
    end, so the copy would only stop at the largest possible key.
    """
    if spec == "-":
        opened: contextlib.AbstractContextManager[BinaryIO] = contextlib.nullcontext(sys.stdin.buffer)
    elif os.path.isdir(spec):
        raise PaddyError(f"{spec} is a directory")
    else:
        try:
            opened = open(spec, "rb")  # a named pipe waits here for a writer
        except FileNotFoundError:
            raise PaddyError(f"no such file: {spec}") from None
        except OSError as error:
            raise PaddyError(f"cannot read {spec}: {error.strerror}") from None

    with opened as source:
        if stat.S_ISCHR(os.fstat(source.fileno()).st_mode) and not source.isatty():
            name = "standard input" if spec == "-" else spec
            raise PaddyError(
                f"{name} is a character device, which never ends; to make a key from a device, "
                "use `paddy generate --source`"
            )
        yield source


class SizeLimit:
    """Passes writes on to `file`, failing once more than `limit` bytes have been written."""

    def __init__(self, file: BinaryIO, limit: int, error: str) -> None:
        self.file = file
        self.limit = limit
        self.error = error
        self.written = 0

    def write(self, data: bytes) -> int:
        self.written += len(data)
        if self.written > self.limit:
            raise PaddyError(self.error)
        return self.file.write(data)


_STDIN_PATH = re.compile(r"/dev/(?:stdin|fd/0)|/proc/(?:self|thread-self)/fd/0")
_STDOUT_PATH = re.compile(r"/dev/(?:stdout|fd/1)|/proc/(?:self|thread-self)/fd/1")


def _names_stream(path: str, stream: re.Pattern[str]) -> bool:
    current = os.path.abspath(path)
    for _ in range(40):
        if stream.fullmatch(current):
            return True
        try:
            target = os.readlink(current)
        except OSError:
            return False
        current = os.path.normpath(os.path.join(os.path.dirname(current), target))
    return False


def names_stdin(path: str) -> bool:
    """Whether `path` stands for the standard input of whoever opens it (/dev/stdin, say), directly
    or through symbolic links.

    Told from the name: macOS's stat describes /dev/fd/0 rather than what it stands for, and opening
    a named pipe to find out would break the pipe of the program that writes to it.
    """
    return _names_stream(path, _STDIN_PATH)


def names_stdout(path: str) -> bool:
    """Whether `path` stands for the standard output of whoever opens it (/dev/stdout, say), told
    from the name as names_stdin tells standard input."""
    return _names_stream(path, _STDOUT_PATH)


def record_usage(key: KeyTarget, kind: str, result: core.CoreResult | None) -> None:
    """Record how much of a key the core used, if it ran.

    Called once the result has been written out, or has failed to be: the pad is spent either way,
    and a failure to record that only warrants a warning.
    """
    if key.ref is None or result is None:
        return
    if (next_offset := result.next_offset()) is None:
        warn("could not tell how much of the key was used, so its usage was not recorded")
        return
    contact, keyname = key.ref
    try:
        contact.record_usage(kind, keyname, next_offset)
    except (PaddyError, OSError) as error:
        warn(f"the key's usage could not be recorded: {error}")


def selected_kinds(args: argparse.Namespace) -> tuple[str, ...]:
    if args.sending:
        return ("send",)
    if args.receiving:
        return ("recv",)
    return KINDS


KEY_ACTIONS = ("list", "import", "export", "rename", "delete")


def keys_contact(args: argparse.Namespace) -> Contact:
    contact = Contact(args.username)
    if not contact.exists():
        hint = " (usage: paddy keys USERNAME ACTION ...)" if args.username in KEY_ACTIONS else ""
        raise PaddyError(f"no such contact: {args.username}{hint}")
    return contact


# -- contacts -------------------------------------------------------------------------


def cmd_contacts_list(args: argparse.Namespace) -> int:
    contacts = Contact.all()
    if not contacts:
        print("no contacts yet; add one with `paddy contacts add`")
        return 0

    rows = [("USERNAME", "NAME", "AKA", "PRONOUNS", "SENDING", "RECEIVING")]
    for contact in contacts:
        try:
            card = contact.load_card()
        except PaddyError as error:
            warn(str(error))
            card = {}
        fields = (" ".join(card.get(field, "").split()) for field in ("Name", "AKA", "Pronouns"))
        send, recv = contact.key_counts()
        rows.append((contact.username, *fields, str(send), str(recv)))
    print_table(rows, right_aligned=(4, 5))
    return 0


def cmd_contacts_info(args: argparse.Namespace) -> int:
    contact = Contact(args.username).require()
    card = contact.load_card()
    send, recv = contact.key_counts()

    print(f"{contact.username} ({plural(send, 'sending key')}, {plural(recv, 'receiving key')})")
    width = max((len(field) for field in card), default=0) + 1
    for field, value in card.items():
        first, *rest = value.splitlines() or [""]
        print(f"  {field + ':':<{width}}  {first}".rstrip())
        for line in rest:
            print(f"  {'':<{width}}  {line}".rstrip())
    return 0


def cmd_contacts_edit(args: argparse.Namespace) -> int:
    contact = Contact(args.username).require()
    card = contact.load_card()

    # Show every standard field, even empty ones, so they're easy to fill in.
    template = {field: card.get(field, "") for field in STANDARD_FIELDS}
    template.update(card)

    fd, tmp = tempfile.mkstemp(prefix=f"paddy-{contact.username}-card-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(template, file, indent=2, ensure_ascii=False)
            file.write("\n")

        while True:
            run_editor(tmp)
            try:
                updated = parse_card(json.loads(Path(tmp).read_text(encoding="utf-8")))
                break
            except (ValueError, PaddyError) as error:
                warn(f"invalid card: {error}")
                if not sys.stdin.isatty() or not confirm("edit it again?", default=True):
                    print("card left unchanged")
                    return 1
    finally:
        os.unlink(tmp)

    if updated == card:
        print("card unchanged")
    else:
        interrupts.hold("saving the card: finishing first")
        contact.save_card(updated)
        print(f"updated {contact.username}'s card")
    return 0


def cmd_contacts_add(args: argparse.Namespace) -> int:
    if args.username is not None:
        contact = Contact(args.username)
        interrupts.hold("adding the contact: finishing first")
        contact.create({})
        print(f"added contact {contact.username}")
        return 0

    while True:
        username = ask("username: ")
        if not is_valid_name(username):
            warn("usernames must be lowercase alphanumeric (a-z, 0-9)")
        elif Contact(username).path.exists():
            warn(f"contact already exists: {username}")
        else:
            break

    card: dict[str, str] = {}
    for field in STANDARD_FIELDS:
        if value := ask(f"{field} (optional): "):
            card[field] = value
    while name := ask("custom field name (optional, leave blank to finish): "):
        if name.casefold() in {field.casefold() for field in (*STANDARD_FIELDS, *card)}:
            warn(f"{name!r} is already a field")
        elif value := ask(f"{name}: "):
            card[name] = value

    interrupts.hold("adding the contact: finishing first")
    Contact(username).create(card)
    print(f"added contact {username}")
    return 0


def cmd_contacts_delete(args: argparse.Namespace) -> int:
    contact = Contact(args.username).require()
    send, recv = contact.key_counts()
    keys = f", including {plural(send, 'sending key')} and {plural(recv, 'receiving key')}" if send or recv else ""
    if not confirm(f"delete contact {contact.username}{keys}? this cannot be undone", assume_yes=args.yes):
        print("cancelled")
        return 1

    interrupts.hold(f"deleting {contact.username}: finishing first, so that no key is left half erased")
    contact.delete()
    print(f"deleted contact {contact.username}")
    return 0


def cmd_contacts_copy(args: argparse.Namespace) -> int:
    source = Contact(args.source).require()
    target = Contact(args.target)
    card = source.load_card()
    interrupts.hold("copying the contact: finishing first")
    target.create(card)
    print(f"copied {source.username}'s card to {target.username}")
    if any(source.key_counts()):
        print("keys were not copied: a pad must never exist in more than one place on the sending side")
    return 0


def cmd_contacts_rename(args: argparse.Namespace) -> int:
    source = Contact(args.old).require()
    target = Contact(args.new).require_absent()
    interrupts.hold("renaming the contact: finishing first")
    os.rename(source.path, target.path)
    print(f"renamed contact {source.username} to {target.username}")
    return 0


# -- keys -----------------------------------------------------------------------------


def cmd_keys_list(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    try:
        offsets = contact.load_offsets()
    except PaddyError as error:
        warn(f"{error}; the keys' usage isn't shown")
        offsets = {kind: {} for kind in KINDS}

    for index, kind in enumerate(KINDS):
        if index:
            print()
        print(f"{KIND_LABELS[kind]} keys:")
        names = contact.keys(kind)
        if not names:
            print("  (none)")
            continue

        rows = []
        for name in names:
            size = contact.key_path(kind, name).stat().st_size
            cells = size // CELL_SIZE
            usage = ""
            if (used := offsets[kind].get(name)) is not None:
                if kind == "send":
                    usage = f"{min(100.0, used / cells * 100) if cells else 100.0:.2f}% used"
                else:
                    usage = f"next offset {used}"
            rows.append((name, format_size(size), usage))
        print_table(rows, right_aligned=(1,), indent="  ")
    return 0


def cmd_keys_import(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    kind = "send" if args.sending else "recv"
    label = KIND_LABELS[kind]
    destination = contact.new_key_path(kind, args.keyname)
    name = "standard input" if args.path == "-" else args.path

    with key_source(args.path) as source:
        if args.path == "-" and source.isatty():
            warn(f"paste the armored key, then press {osutil.EOF_KEYS}")
        regular = stat.S_ISREG(os.fstat(source.fileno()).st_mode)
        # The start of the key says whether it is armored. It is read only once, as a pipe can't
        # be read again.
        head = source.read(armor.SNIFF_SIZE)
        # A start that came up short is all there is. Nothing more is read then: a terminal would
        # wait for its end a second time.
        rest: BinaryIO = source if len(head) == armor.SNIFF_SIZE else io.BytesIO()
        # A raw key is random bytes. What starts with text is armored, behind more text than the
        # start covers, or isn't a key: stored as one, it would give away what it encrypts.
        found = armor.contains_armor(head)
        armored = found or armor.starts_with_text(head)

        with atomic_file(destination, discard=wipe, replace=False) as file:
            output = SizeLimit(
                file,
                MAX_KEY_SIZE,
                f"{name} is larger than a key can be ({format_size(MAX_KEY_SIZE)}, the most the core can use)",
            )
            if armored:
                # Finish the line that the start ends in, so that no line is split in two.
                lines = itertools.chain((head + rest.readline()).splitlines(keepends=True), rest)
                try:
                    checksummed = armor.decode(lines, output, armor.KEY)
                except armor.NoArmor:
                    if found:
                        raise
                    raise PaddyError(
                        f"{name} starts with text, and no armored key was found in it; a raw key is random "
                        "bytes, not text"
                    ) from None
            else:
                output.write(head)
                shutil.copyfileobj(rest, output, 1 << 20)
            size = output.written
            if size < CELL_SIZE:
                raise PaddyError(f"{name} is too small to be a key ({size} bytes; keys are at least 1 KiB)")
            interrupts.hold("importing the key: finishing first")

    details = ""
    if armored:
        details = " (armored, checksum verified)" if checksummed else " (armored, no checksum)"
    print(f"imported {format_size(size)} {label} key {contact.username}:{args.keyname}{details}")
    if size % CELL_SIZE:
        warn(f"the last {size % CELL_SIZE} bytes don't fill a 1 KiB cell and will never be used")
    original = args.path if regular else "the copy you imported from"
    print(f"once you've confirmed the import, securely delete {original} so only one copy of the key remains")
    return 0


def cmd_keys_export(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    kind = "recv" if args.receiving else "send"
    label = KIND_LABELS[kind]
    checksum = checksum_enabled(args)
    key = contact.require_key(kind, args.keyname)

    copy_key(key, Path(args.path), armored=args.armor, checksum=checksum)
    print(f"exported {label} key {contact.username}:{args.keyname} to {args.path}")
    return 0


def cmd_keys_rename(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    kinds = contact.require_any_key(selected_kinds(args), args.old)
    for kind in kinds:
        contact.new_key_path(kind, args.new)  # check every kind before renaming any

    interrupts.hold("renaming the key: finishing first, so that its usage goes with it")
    for kind in kinds:
        contact.rename_key(kind, args.old, args.new)
        print(f"renamed {KIND_LABELS[kind]} key {contact.username}:{args.old} to {args.new}")
    return 0


def cmd_keys_delete(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    kinds = contact.require_any_key(selected_kinds(args), args.keyname)

    description = f"{' and '.join(KIND_LABELS[kind] for kind in kinds)} key{'s' if len(kinds) > 1 else ''}"
    if not confirm(f"delete {description} {contact.username}:{args.keyname}? this cannot be undone", assume_yes=args.yes):
        print("cancelled")
        return 1

    interrupts.hold(f"deleting {contact.username}:{args.keyname}: finishing first, so that no key is left half erased")
    for kind in kinds:
        contact.delete_key(kind, args.keyname)
    print(f"deleted {description} {contact.username}:{args.keyname}")
    return 0


# -- generate / selftest --------------------------------------------------------------


def cmd_generate(args: argparse.Namespace) -> int:
    if args.export is not None:
        if (reference := parse_ref(args.target)) is None:
            raise PaddyError(f"expected username:keyname, got {args.target!r}")
        export: Path | None = Path(args.export)
    elif args.target is not None:
        reference = parse_ref(args.target)
        if reference is None and looks_like_ref(args.target):
            raise PaddyError(
                f"invalid key reference {args.target!r}: usernames and keynames are lowercase alphanumeric "
                f"(to export to a file by that name, write {os.path.join(os.curdir, args.target)})"
            )
        export = None if reference else Path(args.target)
    else:
        raise PaddyError("give a username:keyname to store the key under, an export path, or both")

    kind = "recv" if args.receiving else "send"
    label = KIND_LABELS[kind]
    checksum = checksum_enabled(args)
    if args.armor and export is None:
        raise PaddyError("--armor only applies when exporting the key; give an export path")

    destination: Path | None = None
    if reference is not None:
        destination = Contact(reference[0]).require().new_key_path(kind, reference[1])
    if export is not None:
        if export.exists():
            raise PaddyError(f"{export} already exists; refusing to overwrite it")
        if not export.parent.is_dir():
            raise PaddyError(f"directory does not exist: {export.parent}")

    # The core XORs all of its sources together, and the operating system's generator is always
    # mixed in as a whitener (see core.generate).
    sources = []
    stdin: BinaryIO | None = None
    for source in args.source:
        if source == "-" or names_stdin(source):
            # The core runs in a process group of its own (see core.run), which can't read the terminal.
            if sys.stdin is None or sys.stdin.isatty():
                raise PaddyError(
                    "--source - reads standard input, which is a terminal or closed; pipe the random "
                    "source into paddy, or give its path"
                )
            stdin = sys.stdin.buffer
            continue
        # Windows device paths (\\.\COM3, say) may not report that they exist.
        device = osutil.WINDOWS and source.startswith(("\\\\.\\", "\\\\?\\"))
        if not device and not os.path.exists(source):
            raise PaddyError(f"no such entropy source: {source}")
        # Absolute, so that the core can't take it for one of its own sources (`-`, `getrandom`, ...).
        sources.append(os.path.abspath(source))
    if not args.source and not args.rdseed:
        warn(
            "warning: the operating system's generator is the only entropy source; pads should come "
            "from a true random source, with it only whitening that (see --source and --rdseed)"
        )

    # The core creates the key with the default permissions, so it is generated in a private
    # directory beside where it goes, and only moved into place once complete.
    staging_parent = destination.parent if destination is not None else export.parent
    with private_staging_dir(staging_parent) as staging:
        pad = staging / "key"
        core.generate(pad, args.size, sources, rdseed=args.rdseed, stdin=stdin)
        oschmod.set_mode(pad, PRIVATE_FILE)

        if destination is not None:
            move_new_file(pad, destination)
            pad = destination
        elif not args.armor:
            move_new_file(pad, export)
            pad = export

        # Otherwise, the key exported is a copy (made to be armored, or of the stored key). The
        # staging directory wipes a key left in it.
        if export is not None and pad != export:
            try:
                copy_key(pad, export, armored=args.armor, checksum=checksum)
            except BaseException:
                if reference is not None:
                    flags = (" --armor" if args.armor else "") + (" --receiving" if kind == "recv" else "")
                    warn(
                        f"the key was stored as {reference[0]}:{reference[1]} but not exported; export it "
                        f"with `paddy keys {reference[0]} export {reference[1]} PATH{flags}`"
                    )
                raise

    size = format_size(args.size * MiB)
    if reference is not None:
        print(f"generated {size} {label} key {reference[0]}:{reference[1]}")
    else:
        print(f"generated {size} key")
    if export is not None:
        print(f"exported to {export}{' (armored)' if args.armor else ''}")
        if reference is not None:
            other = KIND_LABELS["recv" if kind == "send" else "send"]
            print(f"give it to {reference[0]} to import as a {other} key, then securely delete it")
    return 0


def selftest_targets(spec: str) -> list[tuple[str, Path, bool]]:
    """The keys `selftest` tests: (label, key file, whether it is armored)."""
    if ref := parse_ref(spec):
        contact = Contact(ref[0]).require()
        return [
            (f"{spec} ({KIND_LABELS[kind]} key)", contact.key_path(kind, ref[1]), False)
            for kind in contact.require_any_key(KINDS, ref[1])
        ]

    path = key_file(spec)
    return [(spec, path, armor.is_armored_file(path))]


VERDICT_NOTES = {
    "PASS": "no sign of non-random key material",
    "WARN": "more failures than chance alone would usually produce; run selftest again to test a fresh sample",
    "FAIL": "this key does not look random; don't use it",
    "ERROR": "none of the tests could be completed",
}


def cmd_selftest(args: argparse.Namespace) -> int:
    targets = selftest_targets(args.target)
    try:
        from . import selftest  # numpy, scipy and randeval are slow to import
    except ModuleNotFoundError as error:
        raise PaddyError(
            f"selftest needs {error.name}, which isn't installed; install the wrapper with its selftest "
            "extra: pip install -e 'python/[selftest]', from the repository"
        ) from None

    exit_code = 0
    for index, (label, path, armored) in enumerate(targets):
        if index:
            print()

        sample, total, unused, sampled = selftest.sample_key(path, args.sample_size, armored=armored)
        print(f"{label}: {format_size(total * CELL_SIZE)}, {unused} of {total} cells unused")
        if sampled == 0:
            print("nothing to test: every cell of this key has been used")
            exit_code = 1
            continue

        scope = "every unused cell" if sampled == unused else "a random sample of unused cells"
        print(f"testing {scope} ({format_size(sampled * CELL_SIZE)})")
        if sampled * CELL_SIZE < selftest.MIN_SAMPLE:
            warn(f"samples under {format_size(selftest.MIN_SAMPLE)} are too small for some tests, which may fail spuriously")

        def progress(done: int, count: int) -> None:
            if sys.stderr.isatty():
                end = "\r\033[K" if done == count else ""
                print(f"\r  running tests: {done}/{count}", end=end, file=sys.stderr, flush=True)

        report = selftest.Report(selftest.run_battery(sample, progress))

        print()
        width = max(len(outcome.name) for outcome in report.outcomes)
        for outcome in report.outcomes:
            if outcome.error is not None:
                print(f"  ERROR  {outcome.name:<{width}}  {outcome.error}")
            else:
                status = "pass" if outcome.passed else "FAIL"
                print(f"  {status:<5}  {outcome.name:<{width}}  p={outcome.p_value:.4f}")
        print()

        completed = len(report.completed)
        errors = len(report.outcomes) - completed
        print(
            f"{completed - report.failures}/{completed} tests passed, {report.failures} failed "
            f"({report.expected_failures:.1f} expected by chance at a {selftest.ALPHA:.0%} significance level)"
            + (f"; {plural(errors, 'test')} could not run" if errors else "")
        )
        print(f"result: {report.verdict} ({VERDICT_NOTES[report.verdict]})")
        if report.verdict in ("FAIL", "ERROR"):
            exit_code = 1
    return exit_code


# -- encrypt / decrypt ----------------------------------------------------------------


def cmd_encrypt(args: argparse.Namespace) -> int:
    key = resolve_key(args.key, "send")
    cells = key.path.stat().st_size // CELL_SIZE
    send_offset = args.send_offset if args.send_offset is not None else cells > SEND_OFFSET_THRESHOLD_CELLS
    checksum = checksum_enabled(args)

    result = None
    try:
        with output_to(args.output) as output:
            if output.isatty() and not args.armor:
                raise PaddyError("refusing to write binary ciphertext to a terminal; use --armor or --output")
            plaintext = read_input(args.input)
            # The core erases the pad before it writes the message, and this process writes it out after.
            interrupts.hold("encrypting: finishing first, as the pad is being spent and stopping now would lose the message")
            result = core.encrypt(key.path, plaintext, send_offset=send_offset, min_length=args.min_length)
            ciphertext = result.stdout
            output.write(armor.encode_bytes(ciphertext, armor.MESSAGE, checksum=checksum) if args.armor else ciphertext)
    finally:
        record_usage(key, "send", result)
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    key = resolve_key(args.key, "recv")

    result = None
    try:
        with data_output(args.output) as write:
            ciphertext = read_input(args.input)
            if armor.contains_armor(ciphertext):
                ciphertext = armor.decode_bytes(ciphertext, armor.MESSAGE)
            # The core erases the pad before it writes the data, and this process writes it out after.
            interrupts.hold("decrypting: finishing first, as the pad is being erased and stopping now would lose the data")
            result = core.decrypt(key.path, ciphertext, require_offset=args.require_offset)
            write(result.stdout)
    finally:
        record_usage(key, "recv", result)
    return 0


# -- argument parsing -----------------------------------------------------------------


def add_armor_options(parser: argparse.ArgumentParser, what: str, *, checksum: bool) -> None:
    parser.add_argument("-a", "--armor", action="store_true", help=f"write the {what} as ASCII-armored text")
    parser.add_argument(
        "--checksum",
        action=argparse.BooleanOptionalAction,
        default=None,  # so checksum_enabled can tell whether it was given explicitly
        help=f"include a CRC32 checksum line in armored output (default: {'on' if checksum else 'off'})",
    )
    parser.set_defaults(checksum_default=checksum)


def add_kind_filter(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--sending", action="store_true", help="only consider sending keys")
    group.add_argument("--receiving", action="store_true", help="only consider receiving keys")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="paddy",
        description="One-time pad encryption with contact and key management.",
        epilog=(
            "Data is stored in ~/paddy (override with $PADDY_HOME). Usernames and keynames are "
            "lowercase alphanumeric; keys are referred to as username:keyname."
        ),
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)

    # contacts
    contacts = commands.add_parser("contacts", help="manage contacts", description="Manage contacts.")
    contacts.set_defaults(func=cmd_contacts_list)
    actions = contacts.add_subparsers(dest="action", metavar="ACTION")

    p = actions.add_parser("list", help="list contacts (the default)")
    p.set_defaults(func=cmd_contacts_list)

    p = actions.add_parser("info", help="show a contact's card")
    p.add_argument("username")
    p.set_defaults(func=cmd_contacts_info)

    p = actions.add_parser("edit", help="edit a contact's card in $VISUAL or $EDITOR")
    p.add_argument("username")
    p.set_defaults(func=cmd_contacts_edit)

    p = actions.add_parser("add", help="add a contact (interactively, if no username is given)")
    p.add_argument("username", nargs="?")
    p.set_defaults(func=cmd_contacts_add)

    p = actions.add_parser("delete", help="delete a contact, securely erasing its keys")
    p.add_argument("username")
    p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    p.set_defaults(func=cmd_contacts_delete)

    p = actions.add_parser("copy", help="copy a contact's card to a new contact (keys are never copied)")
    p.add_argument("source")
    p.add_argument("target")
    p.set_defaults(func=cmd_contacts_copy)

    p = actions.add_parser("rename", help="rename a contact")
    p.add_argument("old")
    p.add_argument("new")
    p.set_defaults(func=cmd_contacts_rename)

    # keys
    keys = commands.add_parser(
        "keys", help="manage a contact's pre-shared keys", description="Manage a contact's pre-shared keys."
    )
    keys.add_argument("username")
    keys.set_defaults(func=cmd_keys_list)
    actions = keys.add_subparsers(dest="action", metavar="ACTION")

    p = actions.add_parser("list", help="list keys and their usage (the default)")
    p.set_defaults(func=cmd_keys_list)

    p = actions.add_parser("import", help="import a raw or armored key (as a receiving key, by default)")
    p.add_argument("keyname")
    p.add_argument("path", help="file or pipe to read the key from, or - for standard input")
    p.add_argument("--sending", action="store_true", help="import as a sending key")
    p.set_defaults(func=cmd_keys_import)

    p = actions.add_parser("export", help="export a key (a sending key, by default)")
    p.add_argument("keyname")
    p.add_argument("path")
    p.add_argument("--receiving", action="store_true", help="export a receiving key")
    add_armor_options(p, "key", checksum=True)
    p.set_defaults(func=cmd_keys_export)

    p = actions.add_parser("rename", help="rename a key (both its sending and receiving keys, by default)")
    p.add_argument("old")
    p.add_argument("new")
    add_kind_filter(p)
    p.set_defaults(func=cmd_keys_rename)

    p = actions.add_parser("delete", help="securely erase a key (both its sending and receiving keys, by default)")
    p.add_argument("keyname")
    add_kind_filter(p)
    p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    p.set_defaults(func=cmd_keys_delete)

    # generate
    p = commands.add_parser(
        "generate",
        help="generate a new key",
        description=(
            "Generate a new key, storing it under username:keyname (as a sending key, by default), "
            "exporting it to a file, or both."
        ),
    )
    p.add_argument("target", nargs="?", metavar="USERNAME:KEYNAME", help="where to store the key")
    p.add_argument("export", nargs="?", metavar="EXPORT_PATH", help="file to export a copy of the key to")
    p.add_argument(
        "--size",
        type=key_size,
        default="8M",
        help=f"key size, e.g. 8M or 1G, at most {MAX_KEY_MIB}M (default: %(default)s)",
    )
    p.add_argument(
        "--rdseed",
        action="store_true",
        help="mix in entropy from the CPU's RDSEED instruction (x86 only; CPUs known to have a faulty one are refused)",
    )
    p.add_argument(
        "--source",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "device, named pipe, or - for standard input, to mix in as an entropy source (repeatable); "
            "the operating system's generator is always mixed in"
        ),
    )
    p.add_argument("--receiving", action="store_true", help="store the key as a receiving key")
    add_armor_options(p, "exported key", checksum=True)
    p.set_defaults(func=cmd_generate)

    # selftest
    p = commands.add_parser(
        "selftest",
        help="test key material for randomness with randeval's test battery",
        description=(
            "Run randeval's full statistical test battery on a key's unused cells. Given "
            "username:keyname, both the sending and receiving keys with that name are tested."
        ),
    )
    p.add_argument("target", metavar="USERNAME:KEYNAME|PATH")
    p.add_argument(
        "--sample-size",
        type=sample_size,
        default="256K",
        metavar="SIZE",
        help="how much key material to test, or 'all'; some tests are quadratic, so large samples are slow (default: %(default)s)",
    )
    p.set_defaults(func=cmd_selftest)

    # encrypt
    p = commands.add_parser("encrypt", help="encrypt a message", description="Encrypt stdin or a file.")
    p.add_argument("key", metavar="USERNAME:KEYNAME|PATH")
    p.add_argument("input", nargs="?", metavar="INPUT", help="file to encrypt (default: stdin)")
    p.add_argument(
        "--send-offset",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="append the pad offset to the message, so the recipient needn't search for it (default: on for keys over 8 MiB)",
    )
    p.add_argument("--min-length", type=min_length, metavar="BYTES", help="pad the message to at least this length")
    p.add_argument("-o", "--output", metavar="PATH", help="write to a file instead of stdout")
    add_armor_options(p, "message", checksum=False)
    p.set_defaults(func=cmd_encrypt)

    # decrypt
    p = commands.add_parser("decrypt", help="decrypt a message", description="Decrypt stdin or a file (raw or armored).")
    p.add_argument("key", metavar="USERNAME:KEYNAME|PATH")
    p.add_argument("input", nargs="?", metavar="INPUT", help="file to decrypt (default: stdin)")
    p.add_argument(
        "--require-offset",
        action="store_true",
        help="reject messages without a pad offset instead of searching the pad for a match",
    )
    p.add_argument("-o", "--output", metavar="PATH", help="write to a file instead of stdout")
    p.set_defaults(func=cmd_decrypt)

    return parser


def main(argv: list[str] | None = None) -> int:
    interrupts.install()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except PaddyError as error:
        print(f"paddy: error: {error}", file=sys.stderr)
        return 1
    except CoreFailure as failure:
        return failure.returncode
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except BrokenPipeError:
        # Don't let the interpreter complain again while flushing the closed stdout at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        print("paddy: error: output pipe was closed", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"paddy: error: {error}", file=sys.stderr)
        return 1
