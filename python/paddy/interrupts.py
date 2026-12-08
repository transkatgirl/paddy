"""Ctrl-C, for every command.

Ctrl-C stops a command at once (by raising KeyboardInterrupt) wherever stopping is harmless, and the
command cleans up on its way out: temporary files are removed, and key material in them erased.
Once Ctrl-C has stopped a command, pressing it again doesn't cut that cleanup short.

Where stopping partway would leave something half done, the command finishes first, answering
each Ctrl-C with a notice:

- `deferred()` finishes a block, and then a Ctrl-C pressed during it stops the command. It is for a
  step that must not be cut short but may be followed by more that can be, like erasing a key.
- `hold()` finishes the whole command. It marks the point of no return, like spending the pad of a
  message that then has to be written out.

`ignored()` leaves Ctrl-C to a child process in the foreground, such as an editor.

The core runs in a process group of its own (see `core.run`), so Ctrl-C at the terminal reaches only
this process, which decides whether the core is stopped. Only Ctrl-C (and Ctrl-Break on Windows) is
handled: a command that is killed can still be cut off anywhere.
"""

from __future__ import annotations

import contextlib
import os
import signal
from collections.abc import Iterator
from dataclasses import dataclass

_SIGNALS = (signal.SIGINT, signal.SIGBREAK) if hasattr(signal, "SIGBREAK") else (signal.SIGINT,)


@dataclass
class _Block:
    notice: str | None
    interrupted: bool = False


_blocks: list[_Block] = []  # deferred() and ignored() blocks in progress, innermost last
_held: str | None = None  # hold()'s notice, once it has been called
_stopping = False  # Ctrl-C has stopped the command, which is cleaning up


def install() -> None:
    """Take over Ctrl-C. Call from the main thread before a command starts."""
    for signum in _SIGNALS:
        signal.signal(signum, _on_interrupt)


def _on_interrupt(signum: int, frame: object) -> None:
    global _stopping
    if _stopping:
        _notify("stopping: cleaning up first")
    elif _held is not None:
        _notify(_held)
    elif _blocks:
        _blocks[-1].interrupted = True
        _notify(_blocks[-1].notice)
    else:
        _stopping = True
        raise KeyboardInterrupt


def _notify(notice: str | None) -> None:
    if notice is None:
        return
    # Written straight to the file descriptor: a signal handler can run in the middle of a write to
    # sys.stderr, which can't be reentered. A terminal has echoed ^C, so start on a fresh line.
    with contextlib.suppress(OSError):
        os.write(2, f"{chr(10) if os.isatty(2) else ''}paddy: {notice}\n".encode(errors="replace"))


@contextlib.contextmanager
def _block(notice: str | None, *, stop_after: bool) -> Iterator[None]:
    global _stopping
    block = _Block(notice)
    _blocks.append(block)
    try:
        yield
    finally:
        _blocks.pop()

    # Reached only if the block finished: an exception that ended it is already on its way out.
    if block.interrupted and stop_after:
        if _blocks:
            _blocks[-1].interrupted = True
        elif _held is None:
            _stopping = True
            raise KeyboardInterrupt


def deferred(notice: str | None) -> contextlib.AbstractContextManager[None]:
    """Finish the block even if Ctrl-C is pressed, then stop the command if it was.

    `notice` is shown for each Ctrl-C during the block; None shows nothing.
    """
    return _block(notice, stop_after=True)


def ignored() -> contextlib.AbstractContextManager[None]:
    """Let Ctrl-C during the block go to a child process in the foreground, which handles it."""
    return _block(None, stop_after=False)


def hold(notice: str) -> None:
    """Finish the command: from now on, Ctrl-C only shows `notice`."""
    global _held
    if _held is None:
        _held = notice
