"""Hash length-extension forgery against MD5(secret||msg) verifiers."""

from __future__ import annotations

from collections.abc import Callable

from oops.attacks.md5_ext import length_extend

VerifyFn = Callable[[bytes, bytes], bool]


def attack(
    message: bytes,
    tag: bytes,
    secret_len: int,
    append: bytes,
    verify: VerifyFn | None = None,
) -> tuple[bytes, bytes, int, bool]:
    """Forge an extended message/tag. Optionally check with `verify`.

    Returns (forged_message, forged_tag, guesses, accepted).
    `guesses` is 1 when secret length is known; if verify is used to search
    lengths, guesses counts tried lengths.
    """
    forged_msg, forged_tag = length_extend(message, tag, secret_len, append)
    guesses = 1
    accepted = verify(forged_msg, forged_tag) if verify is not None else True
    return forged_msg, forged_tag, guesses, accepted


def attack_unknown_length(
    message: bytes,
    tag: bytes,
    append: bytes,
    verify: VerifyFn,
    max_secret_len: int = 64,
) -> tuple[bytes, bytes, int, bool]:
    """Try secret lengths 0..max_secret_len until the verifier accepts."""
    # Length extension only applies to 128-bit MD5-style digests.
    if len(tag) != 16:
        return b"", b"", 1, False
    guesses = 0
    for length in range(max_secret_len + 1):
        guesses += 1
        forged_msg, forged_tag = length_extend(message, tag, length, append)
        if verify(forged_msg, forged_tag):
            return forged_msg, forged_tag, guesses, True
    return b"", b"", guesses, False
