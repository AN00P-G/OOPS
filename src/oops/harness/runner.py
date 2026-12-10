"""Run each attack against weak and fixed targets with fixed seeds."""

from __future__ import annotations

import os
import random
import time
from collections.abc import Iterable

from oops.attacks import length_extension as le_attack
from oops.attacks import padding_oracle as po_attack
from oops.attacks import timing as timing_attack
from oops.targets.length_extension import FixedLengthExtensionTarget, WeakLengthExtensionTarget
from oops.targets.padding_oracle import FixedPaddingOracle, WeakPaddingOracle
from oops.targets.timing import FixedTimingTarget, WeakTimingTarget
from oops.types import TrialResult

ATTACKS = ("padding_oracle", "length_extension", "timing")


def _run_padding(mode: str, seed: int) -> TrialResult:
    rng = random.Random(seed)
    key = rng.randbytes(16)
    message = f"Meet at noon-{seed:04d}!".encode()
    start = time.perf_counter()
    if mode == "weak":
        target = WeakPaddingOracle(key=key)
        # Make IV deterministic via os.urandom monkey? encrypt uses os.urandom.
        # Seed OS RNG indirectly by temporarily replacing urandom.
        ciphertext = _encrypt_with_seeded_iv(target, message, rng)
        try:
            recovered, guesses = po_attack.attack(ciphertext, target.padding_is_valid)
            success = recovered == message
        except Exception:
            guesses, success = 0, False
    else:
        mac_key = rng.randbytes(16)
        target = FixedPaddingOracle(key=key, mac_key=mac_key)
        ciphertext = _encrypt_fixed_with_seeded_iv(target, message, rng)
        # Strip MAC so classic padding attack only sees IV||CT (oracle still checks MAC).
        blob = ciphertext[:-32]
        try:
            recovered, guesses = po_attack.attack(blob, _fixed_oracle_adapter(target))
            success = recovered == message
        except Exception:
            # Expected: MAC check blocks forged IVs → attack fails.
            guesses, success = 4096, False
    seconds = time.perf_counter() - start
    return TrialResult("padding_oracle", mode, seed, guesses, seconds, success)


def _fixed_oracle_adapter(target: FixedPaddingOracle):
    """Attacker-facing oracle: no MAC key, so forged IV/CT queries always fail."""

    def oracle(ciphertext: bytes) -> bool:
        # Without the MAC key the attacker can only attach a dummy tag.
        return target.padding_is_valid(ciphertext + b"\x00" * 32)

    return oracle


def _encrypt_with_seeded_iv(target: WeakPaddingOracle, message: bytes, rng: random.Random) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padder = padding.PKCS7(128).padder()
    data = padder.update(message) + padder.finalize()
    iv = rng.randbytes(16)
    enc = Cipher(algorithms.AES(target.key), modes.CBC(iv)).encryptor()
    return iv + enc.update(data) + enc.finalize()


def _encrypt_fixed_with_seeded_iv(
    target: FixedPaddingOracle, message: bytes, rng: random.Random
) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padder = padding.PKCS7(128).padder()
    data = padder.update(message) + padder.finalize()
    iv = rng.randbytes(16)
    enc = Cipher(algorithms.AES(target.key), modes.CBC(iv)).encryptor()
    ct = iv + enc.update(data) + enc.finalize()
    return ct + target._mac(ct)


def _run_length_extension(mode: str, seed: int) -> TrialResult:
    rng = random.Random(seed)
    secret = rng.randbytes(16)
    message = b"user=guest&role=user"
    append = b"&role=admin"
    start = time.perf_counter()
    if mode == "weak":
        target = WeakLengthExtensionTarget(secret=secret)
        tag = target.tag(message)
        _, _, guesses, success = le_attack.attack(
            message, tag, target.secret_len, append, verify=target.verify
        )
    else:
        target = FixedLengthExtensionTarget(secret=secret)
        tag = target.tag(message)
        # HMAC-SHA256 tags are not MD5 digests; length extension must fail.
        forged_msg, forged_tag, guesses, _ = le_attack.attack(
            message, tag[:16], target.secret_len, append
        )
        _, _, guesses2, success = le_attack.attack_unknown_length(
            message, tag, append, target.verify, max_secret_len=32
        )
        guesses = guesses + guesses2
        success = bool(success) or target.verify(forged_msg, forged_tag)
    seconds = time.perf_counter() - start
    return TrialResult("length_extension", mode, seed, guesses, seconds, success)


def _run_timing(mode: str, seed: int) -> TrialResult:
    rng = random.Random(seed)
    # Small secret + printable alphabet keeps the lab demo fast and stable.
    alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789"
    secret = bytes(rng.choice(alphabet) for _ in range(4))
    delay = 0.0015
    start = time.perf_counter()
    if mode == "weak":
        target = WeakTimingTarget(secret=secret, delay_seconds=delay)
        recovered, guesses, success = timing_attack.attack(
            target.check, length=len(secret), samples=5, alphabet=alphabet
        )
        success = success and recovered == secret
    else:
        target = FixedTimingTarget(secret=secret, delay_seconds=delay)
        recovered, guesses, success = timing_attack.attack(
            target.check, length=len(secret), samples=5, alphabet=alphabet
        )
        success = success and recovered == secret
    seconds = time.perf_counter() - start
    return TrialResult("timing", mode, seed, guesses, seconds, success)


_RUNNERS = {
    "padding_oracle": _run_padding,
    "length_extension": _run_length_extension,
    "timing": _run_timing,
}


def run_trials(
    attacks: Iterable[str] | None = None,
    modes: Iterable[str] | None = None,
    trials: int = 5,
    seed_base: int = 0,
) -> list[TrialResult]:
    chosen = list(attacks) if attacks is not None else list(ATTACKS)
    mode_list = list(modes) if modes is not None else ["weak", "fixed"]
    results: list[TrialResult] = []
    for attack in chosen:
        if attack not in _RUNNERS:
            raise ValueError(f"unknown attack: {attack}")
        for mode in mode_list:
            for i in range(trials):
                seed = seed_base + i
                # Isolate global RNGs per trial
                random.seed(seed)
                os.environ["PYTHONHASHSEED"] = str(seed)
                results.append(_RUNNERS[attack](mode, seed))
    return results
