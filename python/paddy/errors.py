import sys


class PaddyError(Exception):
    """An error reported to the user as a one-line message, without a traceback."""


class CoreFailure(Exception):
    """The core binary failed; it has already explained why on stderr."""

    def __init__(self, returncode: int) -> None:
        super().__init__(f"core exited with status {returncode}")
        self.returncode = returncode


def warn(message: str) -> None:
    """Tell the user about something that doesn't stop the command."""
    sys.stdout.flush()  # keep warnings in order with output when both go to the same place
    print(f"paddy: {message}", file=sys.stderr)
