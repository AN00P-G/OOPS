"""CBC padding-oracle plaintext recovery against a local oracle."""

from __future__ import annotations

from collections.abc import Callable
from cryptography.hazmat.primitives import padding


Oracle = Callable[[bytes], bool]


def recover_block(ciphertext: bytes, oracle: Oracle) -> tuple[bytes, int]:
    """Recover one 16-byte plaintext block (IV || block form). Returns plaintext, guesses."""
    if len(ciphertext) != 32:
        raise ValueError("recover_block expects IV + one ciphertext block (32 bytes)")
    iv, block = ciphertext[:16], ciphertext[16:]
    guesses = 0
    intermediate = bytearray(16)
    for pos in range(15, -1, -1):
        pad = 16 - pos
        found = False
        for guess in range(256):
            guesses += 1
            crafted = bytearray(16)
            for i in range(pos + 1, 16):
                crafted[i] = intermediate[i] ^ pad
            crafted[pos] = guess
            if not oracle(bytes(crafted) + block):
                continue
            if pos == 15:
                check = bytearray(crafted)
                check[14] ^= 1
                if not oracle(bytes(check) + block):
                    continue
            intermediate[pos] = guess ^ pad
            found = True
            break
        if not found:
            raise RuntimeError(f"padding oracle failed at position {pos}")
    plaintext = bytes(intermediate[i] ^ iv[i] for i in range(16))
    return plaintext, guesses


def attack(ciphertext: bytes, oracle: Oracle) -> tuple[bytes, int]:
    """Recover full PKCS7-padded plaintext from a multi-block CBC ciphertext."""
    if len(ciphertext) < 32 or len(ciphertext) % 16 != 0:
        raise ValueError("ciphertext must be IV + one or more 16-byte blocks")
    total_guesses = 0
    blocks = [ciphertext[i : i + 16] for i in range(0, len(ciphertext), 16)]
    recovered = bytearray()
    for i in range(1, len(blocks)):
        piece = blocks[i - 1] + blocks[i]
        plain, guesses = recover_block(piece, oracle)
        recovered.extend(plain)
        total_guesses += guesses
    unpadder = padding.PKCS7(128).unpadder()
    message = unpadder.update(bytes(recovered)) + unpadder.finalize()
    return message, total_guesses
