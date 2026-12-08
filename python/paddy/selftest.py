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

from .store import CELL_SIZE, MAC_KEY_SIZE, key_lock

ALPHA = 0.01  # randeval's significance level
MAX_WORKERS = 6
MIN_SAMPLE = 128 * 1024  # 1 Mbit; NIST SP 800-22 recommends at least this much for several tests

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


def sample_key(source: Path | bytes, sample_size: int | None) -> tuple[bytes, int, int, int]:
    """Sample a key file (holding the core's lock, so it can't change underneath) or raw key bytes."""
    if isinstance(source, bytes):
        return sample_cells(np.frombuffer(source, dtype=np.uint8), sample_size)
    with open(source, "rb") as file, key_lock(file, source, exclusive=False):
        if os.fstat(file.fileno()).st_size < CELL_SIZE:
            return b"", 0, 0, 0
        return sample_cells(np.memmap(file, dtype=np.uint8, mode="r"), sample_size)


def sample_cells(pad: np.ndarray, sample_size: int | None) -> tuple[bytes, int, int, int]:
    """Pick a random, in-order sample of the pad's unused cells.

    Returns (sample, total cells, unused cells, sampled cells). Spent cells are zeroed by
    the core, so they are excluded; a `sample_size` of None tests every unused cell.
    """
    cells = pad[: len(pad) // CELL_SIZE * CELL_SIZE].reshape(-1, CELL_SIZE)

    unused_parts = []
    for start in range(0, len(cells), 1 << 16):
        block = cells[start : start + (1 << 16), :MAC_KEY_SIZE]
        unused_parts.append(np.flatnonzero(np.any(block != 0, axis=1)) + start)
    unused = np.concatenate(unused_parts) if unused_parts else np.array([], dtype=np.int64)

    if sample_size is not None and len(unused) * CELL_SIZE > sample_size:
        count = max(1, sample_size // CELL_SIZE)
        picked = np.sort(np.random.default_rng().choice(unused, size=count, replace=False))
    else:
        picked = unused

    return cells[picked].tobytes(), len(cells), len(unused), len(picked)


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
