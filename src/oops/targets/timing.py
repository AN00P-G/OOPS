"""Byte-by-byte early-exit compare vs constant-time compare."""

from __future__ import annotations

import hmac
import os
import time


class WeakTimingTarget:
    """Compares secrets left-to-right and returns as soon as a byte mismatches.

    An artificial per-matching-byte delay makes the leak measurable and
    reproducible in a lab setting (not a claim about remote RTT attacks).
    """

    def __init__(
        self,
        secret: bytes | None = None,
        delay_seconds: float = 0.002,
    ) -> None:
        self.secret = secret if secret is not None else os.urandom(8)
        self.delay_seconds = delay_seconds

    def check(self, guess: bytes) -> bool:
        if len(guess) != len(self.secret):
            return False
        for i, (a, b) in enumerate(zip(guess, self.secret)):
            if a != b:
                return False
            if self.delay_seconds > 0:
                time.sleep(self.delay_seconds)
        return True


class FixedTimingTarget:
    """Constant-time comparison via hmac.compare_digest."""

    def __init__(self, secret: bytes | None = None, delay_seconds: float = 0.002) -> None:
        self.secret = secret if secret is not None else os.urandom(8)
        # delay_seconds kept for API symmetry; unused on purpose
        self.delay_seconds = delay_seconds

    def check(self, guess: bytes) -> bool:
        if len(guess) != len(self.secret):
            return False
        return hmac.compare_digest(guess, self.secret)
