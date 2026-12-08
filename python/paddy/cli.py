"""Command-line interface: contact and key management around the core paddy binary."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from . import armor, core
from .errors import CoreFailure, PaddyError
from .store import (
    CELL_SIZE,
    KIND_LABELS,
    KINDS,
    SEND_OFFSET_THRESHOLD_CELLS,
    STANDARD_FIELDS,
    Contact,
    copy_key,
    format_size,
    is_valid_name,
    parse_card,
    validate_name,
    wipe,
)

MiB = 1 << 20
_REF_RE = re.compile(r"([a-z0-9]+):([a-z0-9]+)")
_SIZE_RE = re.compile(r"(\d+)\s*(?:([kmgt])(?:i?b)?)?", re.IGNORECASE)
_SIZE_UNITS = {None: MiB, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}
_U32_MAX = (1 << 32) - 1


# -- helpers --------------------------------------------------------------------------


def warn(message: str) -> None:
    sys.stdout.flush()  # keep warnings in order with output when both go to the same place
    print(f"paddy: {message}", file=sys.stderr)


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
    match = _REF_RE.fullmatch(text)
    return (match[1], match[2]) if match else None


def parse_size(text: str) -> int:
    """Parse a size such as 512K, 8M, 8MiB or 1G; plain numbers are MiB."""
    match = _SIZE_RE.fullmatch(text.strip())
    if not match or int(match[1]) == 0:
        raise argparse.ArgumentTypeError(f"invalid size {text!r} (examples: 512K, 8M, 1G; plain numbers are MiB)")
    return int(match[1]) * _SIZE_UNITS[match[2] and match[2].lower()]


def key_size(text: str) -> int:
    """Key size argument, in whole MiB (the unit the core generates in)."""
    size = parse_size(text)
    if size % MiB or size // MiB > _U32_MAX:
        raise argparse.ArgumentTypeError(f"invalid key size {text!r}: must be a whole number of MiB")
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
        value = -1
    if not 0 <= value <= _U32_MAX:
        raise argparse.ArgumentTypeError(f"invalid length {text!r}: must be a number of bytes")
    return value


def checksum_enabled(args: argparse.Namespace, *, default: bool) -> bool:
    if args.checksum is None:
        return default
    if not args.armor:
        raise PaddyError("--checksum/--no-checksum only apply to armored output (--armor)")
    return args.checksum


def print_table(rows: list[tuple[str, ...]], *, right_aligned: tuple[int, ...] = ()) -> None:
    widths = [max(len(row[column]) for row in rows) for column in range(len(rows[0]))]
    for row in rows:
        cells = [
            cell.rjust(width) if column in right_aligned else cell.ljust(width)
            for column, (cell, width) in enumerate(zip(row, widths))
        ]
        print("  ".join(cells).rstrip())


def run_editor(path: str) -> None:
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
    try:
        status = subprocess.run([*shlex.split(editor), path]).returncode
    except FileNotFoundError:
        raise PaddyError(f"editor not found: {editor!r} (set $VISUAL or $EDITOR)") from None
    if status != 0:
        raise PaddyError(f"editor exited with status {status}; the card was left unchanged")


def read_input(path: str | None) -> bytes:
    if path in (None, "-"):
        if sys.stdin.isatty():
            warn("reading from stdin; press Ctrl-D on an empty line when done")
        return sys.stdin.buffer.read()
    try:
        return Path(path).read_bytes()
    except OSError as error:
        raise PaddyError(f"cannot read {path}: {error.strerror}") from None


class Output:
    """Where a result goes: stdout, or a file that is only replaced once the result is ready.

    File destinations are checked before any work is done, because encrypting or decrypting
    spends pad material for good: failing to save the result afterwards would lose it.
    """

    def __init__(self, path: str | None) -> None:
        self.path = None if path in (None, "-") else Path(path)
        self._fd: int | None = None
        self._tmp: str | None = None
        if self.path is not None:
            if self.path.is_dir():
                raise PaddyError(f"{self.path} is a directory")
            try:
                self._fd, self._tmp = tempfile.mkstemp(
                    dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp"
                )
            except OSError as error:
                raise PaddyError(f"cannot write to {self.path}: {error.strerror}") from None

    def is_terminal(self) -> bool:
        return self.path is None and sys.stdout.isatty()

    def write(self, data: bytes) -> None:
        if self.path is None:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            return
        assert self._fd is not None and self._tmp is not None
        fd, self._fd = self._fd, None
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(self._tmp, self.path)
        self._tmp = None

    def discard(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self._tmp is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self._tmp)
            self._tmp = None


@contextlib.contextmanager
def output_to(path: str | None) -> Iterator[Output]:
    output = Output(path)
    try:
        yield output
    finally:
        output.discard()


@dataclass
class KeyTarget:
    path: Path
    contact: Contact | None = None
    kind: str | None = None
    keyname: str | None = None


def resolve_key(spec: str, kind: str) -> KeyTarget:
    """Resolve a username:keyname reference or a raw key file path."""
    if ref := parse_ref(spec):
        username, keyname = ref
        contact = Contact(username).require()
        if not contact.has_key(kind, keyname):
            other = "recv" if kind == "send" else "send"
            hint = f" (it has a {KIND_LABELS[other]} key with that name)" if contact.has_key(other, keyname) else ""
            raise PaddyError(f"{username} has no {KIND_LABELS[kind]} key named {keyname}{hint}")
        return KeyTarget(contact.key_path(kind, keyname), contact, kind, keyname)

    path = Path(spec)
    if not path.is_file():
        hint = " (key references look like username:keyname, in lowercase alphanumerics)" if ":" in spec else ""
        raise PaddyError(f"no such key file: {spec}{hint}")
    if armor.is_armored_file(path):
        # Spent cells are erased in place, so the pad must be used in its raw form.
        raise PaddyError(f"{spec} is an armored key; import it with `paddy keys USERNAME import` first")
    return KeyTarget(path)


def record_usage(key: KeyTarget, result: core.CoreResult) -> None:
    if key.contact is None or key.kind is None or key.keyname is None:
        return
    usage = result.usage()
    if usage is None:
        warn("could not tell how much of the key was used, so its usage was not recorded")
        return
    offset, cells = usage
    key.contact.record_usage(key.kind, key.keyname, offset + cells)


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
        contact.save_card(updated)
        print(f"updated {contact.username}'s card")
    return 0


def cmd_contacts_add(args: argparse.Namespace) -> int:
    if args.username is not None:
        contact = Contact(args.username).require_absent()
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

    for kind in KINDS:
        for keyname in contact.keys(kind):
            wipe(contact.key_path(kind, keyname))
    shutil.rmtree(contact.path)
    print(f"deleted contact {contact.username}")
    return 0


def cmd_contacts_copy(args: argparse.Namespace) -> int:
    source = Contact(args.source).require()
    target = Contact(args.target).require_absent()
    target.create(source.load_card())
    print(f"copied {source.username}'s card to {target.username}")
    if any(source.key_counts()):
        print("keys were not copied: a pad must never exist in more than one place on the sending side")
    return 0


def cmd_contacts_rename(args: argparse.Namespace) -> int:
    source = Contact(args.old).require()
    target = Contact(args.new).require_absent()
    os.rename(source.path, target.path)
    print(f"renamed contact {source.username} to {target.username}")
    return 0


# -- keys -----------------------------------------------------------------------------


def cmd_keys_list(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    offsets = contact.load_offsets()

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
        width = max(len(name) for name, _, _ in rows)
        size_width = max(len(size) for _, size, _ in rows)
        for name, size, usage in rows:
            print(f"  {name:<{width}}  {size:>{size_width}}  {usage}".rstrip())
    return 0


def cmd_keys_import(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    kind = "send" if args.sending else "recv"
    label = KIND_LABELS[kind]
    destination = contact.key_path(kind, args.keyname)
    if destination.exists():
        raise PaddyError(f"{contact.username} already has a {label} key named {args.keyname}")

    source = Path(args.path)
    if not source.is_file():
        raise PaddyError(f"no such file: {source}")
    armored = armor.is_armored_file(source)

    destination.parent.mkdir(mode=0o700, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=destination.parent, prefix=f".{args.keyname}.", suffix=".import")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as output, open(source, "rb") as key:
            if armored:
                checksummed = armor.decode(key, output, armor.KEY)
            else:
                shutil.copyfileobj(key, output, 1 << 20)
            output.flush()
            os.fsync(output.fileno())
        size = tmp.stat().st_size
        if size < CELL_SIZE:
            raise PaddyError(f"{source} is too small to be a key ({size} bytes; keys are at least 1 KiB)")
        os.replace(tmp, destination)
    except BaseException:
        if tmp.exists():
            wipe(tmp)
        raise

    contact.forget_usage(kind, args.keyname)

    details = ""
    if armored:
        details = " (armored, checksum verified)" if checksummed else " (armored, no checksum)"
    print(f"imported {format_size(size)} {label} key {contact.username}:{args.keyname}{details}")
    if size % CELL_SIZE:
        warn(f"the last {size % CELL_SIZE} bytes don't fill a 1 KiB cell and will never be used")
    print(f"once you've confirmed the import, securely delete {source} so only one copy of the key remains")
    return 0


def cmd_keys_export(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    kind = "recv" if args.receiving else "send"
    label = KIND_LABELS[kind]
    checksum = checksum_enabled(args, default=True)
    if not contact.has_key(kind, args.keyname):
        raise PaddyError(f"{contact.username} has no {label} key named {args.keyname}")

    copy_key(contact.key_path(kind, args.keyname), Path(args.path), armored=args.armor, checksum=checksum)
    print(f"exported {label} key {contact.username}:{args.keyname} to {args.path}")
    return 0


def cmd_keys_rename(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    validate_name(args.new, "keyname")
    kinds = [kind for kind in selected_kinds(args) if contact.has_key(kind, args.old)]
    if not kinds:
        raise PaddyError(f"{contact.username} has no {' or '.join(KIND_LABELS[k] for k in selected_kinds(args))} key named {args.old}")
    for kind in kinds:
        if contact.key_path(kind, args.new).exists():
            raise PaddyError(f"{contact.username} already has a {KIND_LABELS[kind]} key named {args.new}")

    for kind in kinds:
        os.rename(contact.key_path(kind, args.old), contact.key_path(kind, args.new))
        contact.rename_usage(kind, args.old, args.new)
        print(f"renamed {KIND_LABELS[kind]} key {contact.username}:{args.old} to {args.new}")
    return 0


def cmd_keys_delete(args: argparse.Namespace) -> int:
    contact = keys_contact(args)
    kinds = [kind for kind in selected_kinds(args) if contact.has_key(kind, args.keyname)]
    if not kinds:
        raise PaddyError(f"{contact.username} has no {' or '.join(KIND_LABELS[k] for k in selected_kinds(args))} key named {args.keyname}")

    description = f"{' and '.join(KIND_LABELS[kind] for kind in kinds)} key{'s' if len(kinds) > 1 else ''}"
    if not confirm(f"delete {description} {contact.username}:{args.keyname}? this cannot be undone", assume_yes=args.yes):
        print("cancelled")
        return 1

    for kind in kinds:
        wipe(contact.key_path(kind, args.keyname))
        contact.forget_usage(kind, args.keyname)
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
        export = None if reference else Path(args.target)
    else:
        raise PaddyError("give a username:keyname to store the key under, an export path, or both")

    kind = "recv" if args.receiving else "send"
    label = KIND_LABELS[kind]
    checksum = checksum_enabled(args, default=True)
    if args.armor and export is None:
        raise PaddyError("--armor only applies when exporting the key; give an export path")

    destination: Path | None = None
    if reference is not None:
        contact = Contact(reference[0]).require()
        destination = contact.key_path(kind, reference[1])
        if destination.exists():
            raise PaddyError(f"{contact.username} already has a {label} key named {reference[1]}")
    if export is not None:
        if export.exists():
            raise PaddyError(f"{export} already exists; refusing to overwrite it")
        if not export.parent.is_dir():
            raise PaddyError(f"directory does not exist: {export.parent}")

    # The core XORs all of its sources together; /dev/urandom is always mixed in as a whitener.
    sources = ["/dev/urandom"]
    for source in args.source:
        if not os.path.exists(source):
            raise PaddyError(f"no such entropy source: {source}")
        sources.append(source)
    if not args.source and not args.rdrand:
        warn(
            "warning: /dev/urandom is the only entropy source; pads should come from a true "
            "random source, with /dev/urandom only whitening it (see --source and --rdrand)"
        )

    with contextlib.ExitStack() as stack:
        if args.rdrand:
            sources.append(stack.enter_context(core.rdrand_source()))

        if destination is not None:
            destination.parent.mkdir(mode=0o700, exist_ok=True)
            pad = destination
        elif export is not None and not args.armor:
            pad = export
        else:
            pad = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="paddy-generate-"))) / "key"

        try:
            result = core.generate(pad, args.size, sources)
            if result.returncode != 0:
                raise CoreFailure(result.returncode)
            os.chmod(pad, 0o600)
        except BaseException:
            if pad.exists():
                wipe(pad)
            raise

        try:
            if export is not None and pad != export:
                copy_key(pad, export, armored=args.armor, checksum=checksum)
        finally:
            if destination is None and pad != export:
                wipe(pad)  # temporary copy made only so it could be armored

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


def selftest_targets(spec: str) -> list[tuple[str, Path | bytes]]:
    if ref := parse_ref(spec):
        contact = Contact(ref[0]).require()
        targets: list[tuple[str, Path | bytes]] = [
            (f"{spec} ({KIND_LABELS[kind]} key)", contact.key_path(kind, ref[1]))
            for kind in KINDS
            if contact.has_key(kind, ref[1])
        ]
        if not targets:
            raise PaddyError(f"{ref[0]} has no key named {ref[1]}")
        return targets

    path = Path(spec)
    if not path.is_file():
        hint = " (key references look like username:keyname, in lowercase alphanumerics)" if ":" in spec else ""
        raise PaddyError(f"no such key file: {spec}{hint}")
    if armor.is_armored_file(path):
        with open(path, "rb") as file:
            return [(spec, armor.decode_bytes(file.read(), armor.KEY))]
    return [(spec, path)]


VERDICT_NOTES = {
    "PASS": "no sign of non-random key material",
    "WARN": "more failures than chance alone would usually produce; run selftest again to test a fresh sample",
    "FAIL": "this key does not look random; don't use it",
    "ERROR": "none of the tests could be completed",
}


def cmd_selftest(args: argparse.Namespace) -> int:
    targets = selftest_targets(args.target)
    from . import selftest  # numpy, scipy and randeval are slow to import

    exit_code = 0
    for index, (label, source) in enumerate(targets):
        if index:
            print()

        sample, total, unused, sampled = selftest.sample_key(source, args.sample_size)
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

        report = selftest.Report(total, unused, sampled, selftest.run_battery(sample, progress))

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
    checksum = checksum_enabled(args, default=False)

    with output_to(args.output) as output:
        if output.is_terminal() and not args.armor:
            raise PaddyError("refusing to write binary ciphertext to a terminal; use --armor or --output")
        plaintext = read_input(args.input)
        result = core.encrypt(key.path, plaintext, send_offset=send_offset, min_length=args.min_length)
        if result.returncode != 0:
            raise CoreFailure(result.returncode)
        record_usage(key, result)
        ciphertext = result.stdout
        output.write(armor.encode_bytes(ciphertext, armor.MESSAGE, checksum=checksum) if args.armor else ciphertext)
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    key = resolve_key(args.key, "recv")

    with output_to(args.output) as output:
        ciphertext = read_input(args.input)
        if armor.contains_armor(ciphertext):
            ciphertext = armor.decode_bytes(ciphertext, armor.MESSAGE)
        result = core.decrypt(key.path, ciphertext, require_offset=args.require_offset)
        if result.returncode != 0:
            raise CoreFailure(result.returncode)
        record_usage(key, result)
        output.write(result.stdout)
    return 0


# -- argument parsing -----------------------------------------------------------------


def add_armor_options(parser: argparse.ArgumentParser, what: str, checksum_default: str) -> None:
    parser.add_argument("-a", "--armor", action="store_true", help=f"write the {what} as ASCII-armored text")
    parser.add_argument(
        "--checksum",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=f"include a CRC32 checksum line in armored output (default: {checksum_default})",
    )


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
    p.add_argument("path")
    p.add_argument("--sending", action="store_true", help="import as a sending key")
    p.set_defaults(func=cmd_keys_import)

    p = actions.add_parser("export", help="export a key (a sending key, by default)")
    p.add_argument("keyname")
    p.add_argument("path")
    p.add_argument("--receiving", action="store_true", help="export a receiving key")
    add_armor_options(p, "key", "on")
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
    p.add_argument("--size", type=key_size, default=key_size("8M"), help="key size, e.g. 8M or 1G (default: 8M)")
    p.add_argument("--rdrand", action="store_true", help="mix in entropy from the CPU's RDRAND instruction")
    p.add_argument(
        "--source",
        action="append",
        default=[],
        metavar="PATH",
        help="file or device to mix in as an entropy source (repeatable); /dev/urandom is always mixed in",
    )
    p.add_argument("--receiving", action="store_true", help="store the key as a receiving key")
    add_armor_options(p, "exported key", "on")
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
        default=sample_size("256K"),
        metavar="SIZE",
        help="how much key material to test, or 'all'; some tests are quadratic, so large samples are slow (default: 256K)",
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
    add_armor_options(p, "message", "off")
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
    args = build_parser().parse_args(argv)
    try:
        return args.func(args) or 0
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
