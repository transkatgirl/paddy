"""Locating and running the core `paddy` binary."""

from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from .errors import CoreFailure, PaddyError


@dataclass
class CoreResult:
    stdout: bytes
    stderr: str

    def usage(self) -> tuple[int, int] | None:
        """The (offset, cells consumed) the core reported after encrypting or decrypting."""
        offset = re.search(r"^offset: (\d+)/\d+", self.stderr, re.MULTILINE)
        consumed = re.search(r"^consumed: (\d+)", self.stderr, re.MULTILINE)
        if offset and consumed:
            return int(offset[1]), int(consumed[1])
        return None


def find_core() -> str:
    """Find the core binary.

    The wrapper itself is installed as `paddy`, so the core can't be looked up under that
    name; instead check $PADDY_CORE, then `paddy-core` on $PATH, then the cargo build
    output next to this package (for editable installs from the repository), then
    `cargo install`'s output in ~/.cargo/bin (or $CARGO_HOME/bin).
    """
    if configured := os.environ.get("PADDY_CORE"):
        if not (os.path.isfile(configured) and os.access(configured, os.X_OK)):
            raise PaddyError(f"PADDY_CORE is set to {configured!r}, which is not an executable file")
        return configured

    if found := shutil.which("paddy-core"):
        return found

    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    candidates = [
        Path(__file__).resolve().parents[2] / "target" / "release" / "paddy",
        cargo_home / "bin" / "paddy",
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    raise PaddyError(
        "cannot find the core paddy binary; install it with `cargo install --path .`, or build "
        "it with `cargo build --release` and either install it on your PATH as `paddy-core` or "
        "set PADDY_CORE to its path"
    )


def run(args: list[str], stdin: bytes | None = None) -> CoreResult:
    """Run the core, relaying its stderr live while also capturing it for parsing.

    Raises CoreFailure if the core fails.
    """
    process = subprocess.Popen(
        [find_core(), *args],
        stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stderr_lines: list[str] = []

    def relay_stderr() -> None:
        assert process.stderr is not None
        for raw in process.stderr:
            line = raw.decode(errors="replace")
            stderr_lines.append(line)
            sys.stderr.write(line)
            sys.stderr.flush()

    relay = threading.Thread(target=relay_stderr, daemon=True)
    try:
        relay.start()
        if stdin is not None:
            assert process.stdin is not None
            # The core reads all of its input before writing any output, so feeding it from
            # this thread can't deadlock. It exits without reading stdin if it can't open the pad.
            with contextlib.suppress(BrokenPipeError):
                process.stdin.write(stdin)
            with contextlib.suppress(BrokenPipeError):
                process.stdin.close()
        assert process.stdout is not None
        stdout = process.stdout.read()
        relay.join()
        returncode = process.wait()
    except BaseException:
        process.kill()
        process.wait()
        raise

    if returncode != 0:
        raise CoreFailure(returncode)
    return CoreResult(stdout, "".join(stderr_lines))


def encrypt(pad: Path, plaintext: bytes, *, send_offset: bool, min_length: int | None) -> CoreResult:
    args = ["encrypt", str(pad), str(send_offset).lower()]
    if min_length is not None:
        args.append(str(min_length))
    return run(args, plaintext)


def decrypt(pad: Path, ciphertext: bytes, *, require_offset: bool) -> CoreResult:
    return run(["decrypt", str(pad), str(require_offset).lower()], ciphertext)


def generate(pad: Path, megabytes: int, sources: list[str]) -> CoreResult:
    return run(["generate", str(pad), str(megabytes), *sources])


@contextlib.contextmanager
def rdrand_source() -> Iterator[str]:
    """Expose the CPU's RDRAND instruction as a named pipe the core can use as an entropy source.

    A pipe (rather than a temporary file) keeps the random data off the disk.
    """
    try:
        # rdrand prints a warning to stdout before raising SystemError on unsupported CPUs.
        with contextlib.redirect_stdout(io.StringIO()):
            import rdrand
    except ImportError:
        raise PaddyError("--rdrand requires the rdrand package (pip install 'paddy[rdrand]')") from None
    except SystemError:
        raise PaddyError("--rdrand is unavailable: this CPU does not support the RDRAND instruction") from None

    generator = rdrand.RdRandom()
    directory = tempfile.mkdtemp(prefix="paddy-rdrand-")
    fifo = os.path.join(directory, "rdrand")
    os.mkfifo(fifo, 0o600)

    def feed() -> None:
        # Blocks until the core opens the pipe, and stops once the core closes it.
        with contextlib.suppress(OSError), open(fifo, "wb", buffering=0) as pipe:
            while True:
                pipe.write(generator.getrandbytes(1 << 16))

    thread = threading.Thread(target=feed, daemon=True)
    thread.start()
    try:
        yield fifo
    finally:
        if thread.is_alive():
            # If the core never opened the pipe, the feeder is still waiting in open();
            # briefly open the read end so it wakes up, fails to write, and exits.
            with contextlib.suppress(OSError):
                os.close(os.open(fifo, os.O_RDONLY | os.O_NONBLOCK))
            thread.join(timeout=5)
        shutil.rmtree(directory, ignore_errors=True)
