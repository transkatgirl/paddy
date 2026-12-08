"""Statistical testing of key material with randeval's full test battery.

randeval's tests are pure Python and some are slow (MultiMCW is linear but expensive,
Mann-Kendall is quadratic), so a random sample of the key's unused cells is tested rather
than the whole key, and the tests are spread across several processes.
"""

from __future__ import annotations

import math
import os
import signal
import warnings
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from . import armor
from .store import CELL_SIZE, MAC_KEY_SIZE, key_lock

ALPHA = 0.01  # randeval's significance level
MAX_WORKERS = 6
MIN_SAMPLE = 128 * 1024  # 1 Mbit; NIST SP 800-22 recommends at least this much for several tests
_READ_SIZE = 1024 * CELL_SIZE

# Run the slowest tests first so they don't end up holding up the end of the run.
_SLOW_TESTS = ("Mann-Kendall", "MultiMCW", "Linear Complexity", "LRS", "MultiMMC", "LZ78Y", "Lempel-Ziv")


@dataclass
class Outcome:
    name: str
    p_value: float | None = None
    passed: bool | None = None
    error: str | None = None


@dataclass
class Report:
    outcomes: list[Outcome]

    @property
    def completed(self) -> list[Outcome]:
        return [outcome for outcome in self.outcomes if outcome.error is None]

    @property
    def failures(self) -> int:
        return sum(1 for outcome in self.completed if not outcome.passed)

    @property
    def expected_failures(self) -> float:
        return len(self.completed) * ALPHA

    @property
    def verdict(self) -> str:
        """Judge the failure count against what chance alone would produce for random data.

        Several tests measure near-identical statistics, so failures are correlated and the
        binomial tail is only a heuristic; hence the separate WARN band.
        """
        n, k = len(self.completed), self.failures
        if n == 0:
            return "ERROR"
        tail = sum(math.comb(n, i) * ALPHA**i * (1 - ALPHA) ** (n - i) for i in range(k, n + 1))
        if tail < 0.001:
            return "FAIL"
        if tail < 0.05:
            return "WARN"
        return "PASS"


def sample_key(path: Path, sample_size: int | None, *, armored: bool) -> tuple[bytes, int, int, int]:
    """Pick a random sample of a key file's unused cells, in key order.

    Returns (sample, total cells, unused cells, sampled cells). The key is read through once, so
    that only the sample is held in memory however large the key is. A raw key is read holding the
    core's lock, so it can't change underneath; an armored one is decoded as it is read.
    """
    sampler = CellSampler(sample_size)
    with open(path, "rb") as file:
        if armored:
            armor.decode(file, sampler, armor.KEY)
        else:
            with key_lock(file, path, exclusive=False):
                while chunk := file.read(_READ_SIZE):
                    sampler.write(chunk)
    return sampler.result()


class CellSampler:
    """Takes a uniform random sample of a key's unused cells as the key is written to it.

    Spent cells are zeroed by the core, so they are excluded; a `sample_size` of None keeps every
    unused cell. Each unused cell is given a random priority, and the `limit` cells with the lowest
    ones are kept (bottom-k sampling), so every set of `limit` unused cells is equally likely.
    """

    def __init__(self, sample_size: int | None) -> None:
        self.limit = None if sample_size is None else max(1, sample_size // CELL_SIZE)
        self.cells = 0
        self.unused = 0
        self._rng = np.random.default_rng()
        self._partial = bytearray()  # the start of a cell yet to be completed
        # (priorities, indices, cells) of the unused cells kept so far, pruned to `limit` now and then.
        self._kept: list[tuple[np.ndarray, np.ndarray, np.ndarray]] = []
        self._kept_count = 0

    def write(self, data: bytes) -> int:
        self._partial += data
        whole = len(self._partial) // CELL_SIZE * CELL_SIZE
        if whole:
            block = np.frombuffer(self._partial, dtype=np.uint8, count=whole).reshape(-1, CELL_SIZE)
            self._add(block)
            del block  # releases the buffer, so that it can be resized
            del self._partial[:whole]
        return len(data)

    def _add(self, block: np.ndarray) -> None:
        unused = np.any(block[:, :MAC_KEY_SIZE] != 0, axis=1)
        indices = np.flatnonzero(unused) + self.cells
        self.cells += len(block)
        self.unused += len(indices)
        if len(indices):
            self._kept.append((self._rng.random(len(indices)), indices, block[unused]))
            self._kept_count += len(indices)
            # Pruned once twice the limit is reached, so that each cell is copied a bounded number of times.
            if self.limit is not None and self._kept_count > 2 * self.limit:
                self._prune()

    def _prune(self) -> None:
        priorities, indices, cells = (np.concatenate(parts) for parts in zip(*self._kept))
        if self.limit is not None and len(priorities) > self.limit:
            lowest = np.argpartition(priorities, self.limit - 1)[: self.limit]
            priorities, indices, cells = priorities[lowest], indices[lowest], cells[lowest]
        self._kept = [(priorities, indices, cells)]
        self._kept_count = len(priorities)

    def result(self) -> tuple[bytes, int, int, int]:
        """(sample, total cells, unused cells, sampled cells), with the sample in key order."""
        if not self._kept:
            return b"", self.cells, self.unused, 0
        self._prune()
        _, indices, cells = self._kept[0]
        return cells[np.argsort(indices)].tobytes(), self.cells, self.unused, len(indices)


def run_battery(sample: bytes, progress: Callable[[int, int], None] | None = None) -> list[Outcome]:
    from randeval.tests_statistical import full_battery

    battery = full_battery()
    order = sorted(
        range(len(battery)),
        key=lambda i: next(
            (rank for rank, slow in enumerate(_SLOW_TESTS) if slow in battery[i].name), len(_SLOW_TESTS)
        ),
    )
    outcomes: list[Outcome] = [Outcome(test.name) for test in battery]

    workers = max(1, min(MAX_WORKERS, os.cpu_count() or 1, len(battery)))
    with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker, initargs=(sample,)) as pool:
        futures = [pool.submit(_run_test, index) for index in order]
        try:
            for done, future in enumerate(as_completed(futures), start=1):
                index, outcome = future.result()
                outcomes[index] = outcome
                if progress:
                    progress(done, len(battery))
        except BaseException:
            # A test can run for a long time inside numpy, where a worker wouldn't notice Ctrl-C,
            # and leaving the pool waits for it. So the workers are stopped instead.
            _stop_workers(pool)
            raise

    return outcomes


def _stop_workers(pool: ProcessPoolExecutor) -> None:
    if terminate := getattr(pool, "terminate_workers", None):  # Python 3.14+
        terminate()
        return
    processes = list((pool._processes or {}).values())
    pool.shutdown(wait=False, cancel_futures=True)
    for process in processes:
        process.terminate()


# -- worker processes -----------------------------------------------------------------

_sequence = None


def _init_worker(sample: bytes) -> None:
    global _sequence
    from randeval import RandomSequence

    # Ctrl-C at the terminal reaches the workers too; the parent stops them (see run_battery).
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    warnings.simplefilter("ignore")
    _sequence = RandomSequence(sample)


def _run_test(index: int) -> tuple[int, Outcome]:
    from randeval.tests_statistical import full_battery

    test = full_battery()[index]
    try:
        result = _sequence.test(test)
    except Exception as error:  # a test that can't cope with the input shouldn't sink the run
        return index, Outcome(test.name, error=f"{type(error).__name__}: {error}")
    return index, Outcome(
        result.test_name, p_value=float(result.p_value), passed=result.verdict.value == "pass"
    )
