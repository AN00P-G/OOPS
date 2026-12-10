"""Tests for MD5 length-extension forgery and HMAC fix."""

import hashlib

from oops.attacks.length_extension import attack, attack_unknown_length
from oops.attacks.md5_ext import _process_chunk, digest_to_state, md5_padding, state_to_digest
from oops.targets.length_extension import FixedLengthExtensionTarget, WeakLengthExtensionTarget


def _pure_md5(data: bytes) -> bytes:
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    padded = data + md5_padding(len(data))
    for i in range(0, len(padded), 64):
        state = _process_chunk(state, padded[i : i + 64])
    return state_to_digest(state)


def test_pure_md5_matches_hashlib():
    for msg in [b"", b"a", b"abc", b"hello world", b"x" * 100]:
        assert _pure_md5(msg) == hashlib.md5(msg).digest()


def test_weak_length_extension_forgery_accepted():
    secret = b"super-secret-key"
    target = WeakLengthExtensionTarget(secret=secret)
    message = b"user=guest"
    tag = target.tag(message)
    append = b"&admin=true"
    forged_msg, forged_tag, guesses, ok = attack(
        message, tag, len(secret), append, verify=target.verify
    )
    assert ok
    assert guesses == 1
    assert append in forged_msg
    assert target.verify(forged_msg, forged_tag)


def test_unknown_secret_length_still_works():
    target = WeakLengthExtensionTarget(secret=b"abcdefghijklmnop")
    message = b"count=1"
    tag = target.tag(message)
    forged_msg, forged_tag, guesses, ok = attack_unknown_length(
        message, tag, b"|x=1", target.verify, max_secret_len=32
    )
    assert ok
    assert guesses == len(target.secret) + 1
    assert target.verify(forged_msg, forged_tag)


def test_fixed_hmac_rejects_length_extension():
    target = FixedLengthExtensionTarget(secret=b"super-secret-key")
    message = b"user=guest"
    tag = target.tag(message)
    # Feed truncated/padded bytes into MD5 extender; HMAC must reject.
    forged_msg, forged_tag, _, _ = attack(message, tag[:16], len(target.secret), b"&admin=true")
    assert not target.verify(forged_msg, forged_tag)
    _, _, _, ok = attack_unknown_length(
        message, tag, b"&admin=true", target.verify, max_secret_len=24
    )
    assert not ok
