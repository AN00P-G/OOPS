"""AES-CBC padding-oracle targets: weak (leaks padding) and fixed (MAC-then-decrypt)."""

from __future__ import annotations

import hmac
import os
from hashlib import sha256

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class WeakPaddingOracle:
    """Decrypts AES-CBC and reports whether PKCS7 padding is valid."""

    def __init__(self, key: bytes | None = None) -> None:
        self.key = key if key is not None else os.urandom(16)

    def encrypt(self, message: bytes) -> bytes:
        padder = padding.PKCS7(128).padder()
        data = padder.update(message) + padder.finalize()
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(self.key), modes.CBC(iv)).encryptor()
        return iv + enc.update(data) + enc.finalize()

    def padding_is_valid(self, ciphertext: bytes) -> bool:
        if len(ciphertext) < 32 or len(ciphertext) % 16 != 0:
            return False
        iv, body = ciphertext[:16], ciphertext[16:]
        dec = Cipher(algorithms.AES(self.key), modes.CBC(iv)).decryptor()
        data = dec.update(body) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        try:
            unpadder.update(data)
            unpadder.finalize()
            return True
        except ValueError:
            return False


class FixedPaddingOracle:
    """Encrypt-then-MAC: rejects forged ciphertexts before any padding check."""

    def __init__(self, key: bytes | None = None, mac_key: bytes | None = None) -> None:
        self.key = key if key is not None else os.urandom(16)
        self.mac_key = mac_key if mac_key is not None else os.urandom(16)

    def _mac(self, blob: bytes) -> bytes:
        return hmac.new(self.mac_key, blob, sha256).digest()

    def encrypt(self, message: bytes) -> bytes:
        padder = padding.PKCS7(128).padder()
        data = padder.update(message) + padder.finalize()
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(self.key), modes.CBC(iv)).encryptor()
        ct = iv + enc.update(data) + enc.finalize()
        return ct + self._mac(ct)

    def padding_is_valid(self, ciphertext: bytes) -> bool:
        """Attacker-facing oracle: only True when MAC verifies (no padding leak)."""
        if len(ciphertext) < 32 + 32:
            return False
        blob, tag = ciphertext[:-32], ciphertext[-32:]
        if not hmac.compare_digest(self._mac(blob), tag):
            return False
        if len(blob) < 32 or len(blob) % 16 != 0:
            return False
        iv, body = blob[:16], blob[16:]
        dec = Cipher(algorithms.AES(self.key), modes.CBC(iv)).decryptor()
        data = dec.update(body) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        try:
            unpadder.update(data)
            unpadder.finalize()
            return True
        except ValueError:
            return False
