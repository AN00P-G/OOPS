"""Timing attack against early-exit byte comparisons (lab-delayed oracle)."""

from __future__ import annotations

import statistics
import time
from collections.abc import Callable

CheckFn = Callable[[bytes], bool]


def _median_latency(check: CheckFn, guess: bytes, samples: int) -> float:
    times: list[float] = []
    for _ in range(samples):
        start = time.perf_counter()
        check(guess)
        times.append(time.perf_counter() - start)
    return statistics.median(times)


def attack(
    check: CheckFn,
    length: int,
    samples: int = 7,
    alphabet: bytes | None = None,
) -> tuple[bytes, int, bool]:
    """Recover a secret of known `length` by maximizing per-byte latency.

    Returns (recovered, guesses, success_flag_from_final_check).
    """
    if alphabet is None:
        alphabet = bytes(range(256))
    recovered = bytearray(b"\x00" * length)
    guesses = 0
    for pos in range(length):
        best_byte = 0
        best_time = -1.0
        for b in alphabet:
            guesses += 1
            candidate = bytearray(recovered)
            candidate[pos] = b
            # Leave trailing bytes as 0; early-exit still delays on prefix matches.
            latency = _median_latency(check, bytes(candidate), samples)
            if latency > best_time:
                best_time = latency
                best_byte = b
        recovered[pos] = best_byte
    ok = check(bytes(recovered))
    return bytes(recovered), guesses, ok
