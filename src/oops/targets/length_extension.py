"""Homemade MD5(secret||msg) tag vs HMAC-SHA256 fixed verifier."""

from __future__ import annotations

import hashlib
import hmac
import os


class WeakLengthExtensionTarget:
    """Accepts tags computed as MD5(secret || message) — forgeable via length extension."""

    def __init__(self, secret: bytes | None = None) -> None:
        self.secret = secret if secret is not None else os.urandom(16)

    @property
    def secret_len(self) -> int:
        return len(self.secret)

    def tag(self, message: bytes) -> bytes:
        return hashlib.md5(self.secret + message).digest()

    def verify(self, message: bytes, tag: bytes) -> bool:
        return hmac.compare_digest(self.tag(message), tag)


class FixedLengthExtensionTarget:
    """HMAC-SHA256 tag — not vulnerable to MD5-style length extension."""

    def __init__(self, secret: bytes | None = None) -> None:
        self.secret = secret if secret is not None else os.urandom(16)

    @property
    def secret_len(self) -> int:
        return len(self.secret)

    def tag(self, message: bytes) -> bytes:
        return hmac.new(self.secret, message, hashlib.sha256).digest()

    def verify(self, message: bytes, tag: bytes) -> bool:
        return hmac.compare_digest(self.tag(message), tag)
