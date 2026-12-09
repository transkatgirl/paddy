"""ASCII armor for paddy messages and keys.

    --- BEGIN PADDY MESSAGE ---
    <base64, 64 characters per line>
    --- CHECKSUM 1A2B3C4D ---        (optional CRC32 of the decoded data)
    --- END PADDY MESSAGE ---

Text before the header and after the footer is ignored, so armored data can be pasted
straight out of an email or chat message.
"""

from __future__ import annotations

import base64
import binascii
import io
import re
import zlib
from collections.abc import Iterable
from pathlib import Path
from typing import BinaryIO

from .errors import PaddyError

MESSAGE = "MESSAGE"
KEY = "KEY"

HEADER_PREFIX = b"--- BEGIN PADDY "
_HEADER_RE = re.compile(rb"--- BEGIN PADDY ([A-Z]+) ---")
_CHECKSUM_RE = re.compile(rb"--- CHECKSUM ([0-9A-Fa-f]{8}) ---")

# How much of the start of the input is searched for a BEGIN line. Raw keys are random, so they
# won't contain one.
SNIFF_SIZE = 1 << 16

# How much of the start of the input says whether it is text (see starts_with_text): a key's first
# cell. The bytes that text doesn't have are the C0 controls but tab, line feed, form feed and
# carriage return, and DEL.
_TEXT_SAMPLE = 1024
_NOT_TEXT = re.compile(rb"[\x00-\x08\x0b\x0e-\x1f\x7f]")

_LINE_BYTES = 48  # encodes to 64 base64 characters
_CHUNK_BYTES = _LINE_BYTES * 1024
_DECODE_BATCH = 1 << 16


class NoArmor(PaddyError):
    """The input has no armored block of the kind wanted."""


def _header(kind: str) -> bytes:
    return f"--- BEGIN PADDY {kind} ---".encode()


def _footer(kind: str) -> bytes:
    return f"--- END PADDY {kind} ---".encode()


def encode(source: BinaryIO, output: BinaryIO, kind: str, *, checksum: bool) -> None:
    output.write(_header(kind) + b"\n")
    crc = 0
    # Buffered reads only come up short at EOF, so every chunk but the last is a whole
    # number of lines, and base64 padding can only appear at the very end.
    while chunk := source.read(_CHUNK_BYTES):
        crc = zlib.crc32(chunk, crc)
        encoded = base64.b64encode(chunk)
        output.write(b"\n".join(encoded[i : i + 64] for i in range(0, len(encoded), 64)) + b"\n")
    if checksum:
        output.write(f"--- CHECKSUM {crc:08X} ---\n".encode())
    output.write(_footer(kind) + b"\n")


def encode_bytes(data: bytes, kind: str, *, checksum: bool) -> bytes:
    output = io.BytesIO()
    encode(io.BytesIO(data), output, kind, checksum=checksum)
    return output.getvalue()


def decode(lines: Iterable[bytes], output: BinaryIO, kind: str) -> bool:
    """Decode the first armored block of `kind` found in `lines` into `output`.

    Returns whether the block carried a checksum (which is verified if present).
    """
    noun = kind.lower()
    footer = _footer(kind)
    lines = iter(lines)  # the header search and the body share a single pass

    for raw in lines:
        if match := _HEADER_RE.fullmatch(raw.strip()):
            found = match.group(1).decode()
            if found != kind:
                raise PaddyError(f"expected an armored {noun}, but found an armored {found.lower()}")
            break
    else:
        raise NoArmor(f"no armored {noun} found (missing '{_header(kind).decode()}' line)")

    crc = 0
    expected_crc: int | None = None
    pending = bytearray()

    def flush(text: bytes | bytearray) -> None:
        nonlocal crc
        try:
            chunk = base64.b64decode(text, validate=True)
        except binascii.Error as error:
            raise PaddyError(f"armored {noun} is corrupted ({error})") from None
        crc = zlib.crc32(chunk, crc)
        output.write(chunk)

    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if line == footer:
            break
        if expected_crc is not None:
            raise PaddyError(f"armored {noun} is corrupted (data after the checksum line)")
        if match := _CHECKSUM_RE.fullmatch(line):
            expected_crc = int(match.group(1), 16)
        elif line.startswith(b"---"):
            raise PaddyError(f"armored {noun} is corrupted (unexpected line {line[:40].decode(errors='replace')!r})")
        else:
            pending += line
            if len(pending) >= _DECODE_BATCH:
                # Decode whole base64 quanta now, carrying any remainder into the next batch.
                usable = len(pending) - len(pending) % 4
                flush(pending[:usable])
                del pending[:usable]
    else:
        raise PaddyError(f"armored {noun} is truncated (missing '{footer.decode()}' line)")

    if len(pending) % 4:
        raise PaddyError(f"armored {noun} is corrupted (truncated base64 data)")
    flush(pending)
    if expected_crc is not None and crc != expected_crc:
        raise PaddyError(
            f"armored {noun} is corrupted (checksum is {crc:08X}, expected {expected_crc:08X})"
        )
    return expected_crc is not None


def decode_bytes(data: bytes, kind: str) -> bytes:
    output = io.BytesIO()
    decode(data.splitlines(), output, kind)
    return output.getvalue()


def contains_armor(data: bytes) -> bool:
    return HEADER_PREFIX in data


def starts_with_text(data: bytes) -> bool:
    """Whether `data` starts with a key cell's worth of text, as armor and whatever comes before it
    do, and as a raw key never does.

    A raw key is random bytes, or zeros where it has been used: the chance that a cell of random
    bytes has none of the bytes that text lacks is under 1 in 10^50. So what starts with text is
    armored, perhaps behind more text than SNIFF_SIZE covers, or isn't a key at all.
    """
    sample = data[:_TEXT_SAMPLE]
    return len(sample) == _TEXT_SAMPLE and _NOT_TEXT.search(sample) is None


def is_armored_file(path: Path) -> bool:
    """Whether a file holds an armored block.

    Judged from its start (see SNIFF_SIZE), which keeps a large raw key from being read through,
    unless that start is text: a block can follow any amount of text, so the file is then searched
    to its end.
    """
    with open(path, "rb") as file:
        data = file.read(SNIFF_SIZE)
        if not starts_with_text(data):
            return contains_armor(data)
        while not contains_armor(data):
            more = file.read(SNIFF_SIZE)
            if not more:
                return False
            # With the end of what was searched, where a BEGIN line may be cut in two.
            data = data[1 - len(HEADER_PREFIX) :] + more
        return True


def is_text_file(path: Path) -> bool:
    """Whether a file starts with text (see starts_with_text), so that it can't be a raw key."""
    with open(path, "rb") as file:
        return starts_with_text(file.read(_TEXT_SAMPLE))
