"""Minimal MD5 with state restore for length-extension demos (lab use only)."""

from __future__ import annotations

import struct

_S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]
_K = [int(abs(__import__("math").sin(i + 1)) * 2**32) & 0xFFFFFFFF for i in range(64)]


def _left_rotate(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _process_chunk(state: list[int], chunk: bytes) -> list[int]:
    assert len(chunk) == 64
    w = list(struct.unpack("<16I", chunk))
    a, b, c, d = state
    for i in range(64):
        if i < 16:
            f = (b & c) | (~b & d)
            g = i
        elif i < 32:
            f = (d & b) | (~d & c)
            g = (5 * i + 1) % 16
        elif i < 48:
            f = b ^ c ^ d
            g = (3 * i + 5) % 16
        else:
            f = c ^ (b | ~d)
            g = (7 * i) % 16
        f = (f + a + _K[i] + w[g]) & 0xFFFFFFFF
        a, d, c, b = d, c, b, (b + _left_rotate(f, _S[i])) & 0xFFFFFFFF
    return [
        (state[0] + a) & 0xFFFFFFFF,
        (state[1] + b) & 0xFFFFFFFF,
        (state[2] + c) & 0xFFFFFFFF,
        (state[3] + d) & 0xFFFFFFFF,
    ]


def md5_padding(message_len: int) -> bytes:
    """PKCS-style MD5 padding for a message of the given byte length."""
    bit_len = message_len * 8
    pad = b"\x80"
    pad += b"\x00" * ((55 - message_len) % 64)
    pad += struct.pack("<Q", bit_len)
    return pad


def digest_to_state(digest: bytes) -> list[int]:
    if len(digest) != 16:
        raise ValueError("MD5 digest must be 16 bytes")
    return list(struct.unpack("<4I", digest))


def state_to_digest(state: list[int]) -> bytes:
    return struct.pack("<4I", *state)


def md5_continue(digest: bytes, prior_len: int, extra: bytes) -> bytes:
    """Continue MD5 from an existing digest as if `prior_len` bytes were already hashed."""
    state = digest_to_state(digest)
    # Only full blocks already absorbed; continue with `extra` then final padding.
    # `prior_len` must be a multiple of 64 when used for length extension (secret||msg||glue).
    data = extra
    total_len = prior_len + len(extra)
    # Process complete blocks in extra first? For length extension, glue ends a block
    # boundary so prior_len % 64 == 0 and we just hash extra + padding.
    padded = data + md5_padding(total_len)
    for i in range(0, len(padded), 64):
        state = _process_chunk(state, padded[i : i + 64])
    return state_to_digest(state)


def length_extend(
    original_message: bytes,
    original_digest: bytes,
    secret_len: int,
    append: bytes,
) -> tuple[bytes, bytes]:
    """Forge (new_message, new_digest) for MD5(secret || message) tags.

    Returns the attacker-visible message (without secret) and the forged tag.
    """
    glue = md5_padding(secret_len + len(original_message))
    forged_message = original_message + glue + append
    prior_len = secret_len + len(original_message) + len(glue)
    assert prior_len % 64 == 0
    forged_digest = md5_continue(original_digest, prior_len, append)
    return forged_message, forged_digest
