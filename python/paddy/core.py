"""Locating and running the core `paddy` binary."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from . import interrupts, osutil
from .errors import CoreFailure, PaddyError

# Writes the core's input to the pipe, until the core has had enough and closes it.
Feed = Callable[[BinaryIO], None]


@dataclass
class CoreResult:
    stdout: bytes
    stderr: str

    def next_offset(self) -> int | None:
        """The offset just past the cells the core reported consuming while encrypting or decrypting."""
        offset = re.search(r"^offset: (\d+)/\d+", self.stderr, re.MULTILINE)
        consumed = re.search(r"^consumed: (\d+)", self.stderr, re.MULTILINE)
        if offset and consumed:
            return int(offset[1]) + int(consumed[1])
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
        Path(__file__).resolve().parents[2] / "target" / "release" / osutil.executable("paddy"),
        cargo_home / "bin" / osutil.executable("paddy"),
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    raise PaddyError(
        "cannot find the core paddy binary; install it with `cargo install --path .`, or build "
        "it with `cargo build --release` and either install it on your PATH as `paddy-core` or "
        "set PADDY_CORE to its path"
    )


def run(args: list[str], stdin: bytes | Feed | None = None) -> CoreResult:
    """Run the core, relaying its stderr live while also capturing it for parsing.

    `stdin` is the core's input: bytes, or a function that writes it (see Feed).

    The core runs where the terminal's Ctrl-C can't reach it. If Ctrl-C stops this process
    while the core runs, which interrupts allows only where that is harmless, the core is killed.
    Raises CoreFailure if the core fails.
    """
    command = [find_core(), *args]
    stdout: list[bytes] = []
    stderr_lines: list[str] = []

    def feed() -> None:
        assert process.stdin is not None
        # The core may stop reading before the input ends: it failed, or a generate source has
        # given it enough. The pipe then breaks.
        with contextlib.suppress(OSError), process.stdin:
            if callable(stdin):
                stdin(process.stdin)
            else:
                process.stdin.write(stdin)

    def collect_stdout() -> None:
        assert process.stdout is not None
        with process.stdout:
            stdout.append(process.stdout.read())

    def relay_stderr() -> None:
        assert process.stderr is not None
        with process.stderr:
            for raw in process.stderr:
                line = raw.decode(errors="replace")
                stderr_lines.append(line)
                sys.stderr.write(line)
                sys.stderr.flush()

    process: subprocess.Popen[bytes] | None = None
    threads: list[threading.Thread] = []
    try:
        # A Ctrl-C while the core starts takes effect once `process` is set, so it can be killed.
        with interrupts.deferred(None):
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                **osutil.SEPARATE_PROCESS_GROUP,
            )
            workers = [collect_stdout, relay_stderr] + ([feed] if stdin is not None else [])
            threads = [threading.Thread(target=worker, daemon=True) for worker in workers]
            for thread in threads:
                thread.start()
        returncode = _wait(process)
    except BaseException:
        if process is not None:
            process.kill()
            process.wait()
        raise
    finally:
        for thread in threads:
            thread.join()

    if returncode != 0:
        raise CoreFailure(returncode)
    return CoreResult(b"".join(stdout), "".join(stderr_lines))


def _wait(process: subprocess.Popen[bytes]) -> int:
    # Polled: on Windows, a wait without a timeout can't be interrupted by Ctrl-C.
    while True:
        try:
            return process.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            pass


def encrypt(pad: Path, plaintext: bytes, *, send_offset: bool, min_length: int | None) -> CoreResult:
    args = ["encrypt", str(pad), str(send_offset).lower()]
    if min_length is not None:
        args.append(str(min_length))
    return run(args, plaintext)


def decrypt(pad: Path, ciphertext: bytes, *, require_offset: bool) -> CoreResult:
    return run(["decrypt", str(pad), str(require_offset).lower()], ciphertext)


def generate(pad: Path, megabytes: int, sources: list[str], *, rdseed: bool) -> CoreResult:
    """Generate a pad from the operating system's generator, XORed with `sources` (absolute paths of
    files or devices) and, with `rdseed`, the CPU's RDSEED instruction.

    The operating system's generator reaches the core through its stdin, which works on every
    platform (Windows has no /dev/urandom).
    """
    return run(["generate", str(pad), str(megabytes), "-", *sources, *(["rdseed"] if rdseed else [])], _os_random)


def _os_random(pipe: BinaryIO) -> None:
    while True:
        pipe.write(os.urandom(1 << 16))
