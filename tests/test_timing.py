"""Tests for timing attack and constant-time fix."""

from oops.attacks.timing import attack
from oops.targets.timing import FixedTimingTarget, WeakTimingTarget


def test_weak_timing_recovers_secret():
    alphabet = b"abc123"
    secret = b"a1b2"
    target = WeakTimingTarget(secret=secret, delay_seconds=0.002)
    recovered, guesses, ok = attack(
        target.check, length=len(secret), samples=5, alphabet=alphabet
    )
    assert ok
    assert recovered == secret
    assert guesses == len(secret) * len(alphabet)


def test_fixed_timing_does_not_reliably_recover():
    alphabet = b"abc123"
    secret = b"a1b2"
    target = FixedTimingTarget(secret=secret)
    # Constant-time compare: latency ranking should not recover the secret.
    successes = 0
    for _ in range(3):
        recovered, _, ok = attack(
            target.check, length=len(secret), samples=3, alphabet=alphabet
        )
        if ok and recovered == secret:
            successes += 1
    assert successes == 0
