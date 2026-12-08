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

_LINE_BYTES = 48  # encodes to 64 base64 characters
_CHUNK_BYTES = _LINE_BYTES * 1024
_DECODE_BATCH = 1 << 16


def _header(kind: str) -> bytes:
    return f"--- BEGIN PADDY {kind} ---".encode()


def _footer(kind: str) -> bytes:
    return f"--- END PADDY {kind} ---".encode()


def _read_full(source: BinaryIO, size: int) -> bytes:
    """Read exactly `size` bytes unless EOF comes first (pipes may return short reads)."""
    parts = []
    while size > 0 and (part := source.read(size)):
        parts.append(part)
        size -= len(part)
    return b"".join(parts)


def encode(source: BinaryIO, output: BinaryIO, kind: str, *, checksum: bool) -> None:
    output.write(_header(kind) + b"\n")
    crc = 0
    while chunk := _read_full(source, _CHUNK_BYTES):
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
    state = "before"
    expected_crc: int | None = None
    crc = 0
    pending: list[bytes] = []
    pending_length = 0

    def flush(final: bool) -> None:
        nonlocal crc, pending, pending_length
        text = b"".join(pending)
        usable = len(text) if final else len(text) - len(text) % 4
        if final and usable % 4:
            raise PaddyError(f"armored {noun} is corrupted (truncated base64 data)")
        try:
            chunk = base64.b64decode(text[:usable], validate=True)
        except binascii.Error as error:
            raise PaddyError(f"armored {noun} is corrupted ({error})") from None
        crc = zlib.crc32(chunk, crc)
        output.write(chunk)
        pending = [text[usable:]]
        pending_length = len(pending[0])

    for raw in lines:
        line = raw.strip()
        if state == "before":
            if match := _HEADER_RE.fullmatch(line):
                found = match.group(1).decode()
                if found != kind:
                    raise PaddyError(f"expected an armored {noun}, but found an armored {found.lower()}")
                state = "body"
            continue

        if not line:
            continue
        if line == footer:
            state = "done"
            break
        if expected_crc is not None:
            raise PaddyError(f"armored {noun} is corrupted (data after the checksum line)")
        if match := _CHECKSUM_RE.fullmatch(line):
            expected_crc = int(match.group(1), 16)
            continue
        if line.startswith(b"---"):
            raise PaddyError(f"armored {noun} is corrupted (unexpected line {line[:40].decode(errors='replace')!r})")

        pending.append(line)
        pending_length += len(line)
        if pending_length >= _DECODE_BATCH:
            flush(final=False)

    if state == "before":
        raise PaddyError(f"no armored {noun} found (missing '{_header(kind).decode()}' line)")
    if state == "body":
        raise PaddyError(f"armored {noun} is truncated (missing '{footer.decode()}' line)")

    flush(final=True)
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


def is_armored_file(path: Path) -> bool:
    """Guess whether a file is armored; raw pads are random, so they won't contain the header."""
    with open(path, "rb") as file:
        return contains_armor(file.read(1 << 16))
