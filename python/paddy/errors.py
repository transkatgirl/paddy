class PaddyError(Exception):
    """An error reported to the user as a one-line message, without a traceback."""


class CoreFailure(Exception):
    """The core binary failed; it has already explained why on stderr."""

    def __init__(self, returncode: int) -> None:
        super().__init__(f"core exited with status {returncode}")
        self.returncode = returncode or 1
