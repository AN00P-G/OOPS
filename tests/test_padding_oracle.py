"""Tests for AES-CBC padding-oracle attack and its fix."""

from oops.attacks.padding_oracle import attack
from oops.targets.padding_oracle import FixedPaddingOracle, WeakPaddingOracle


def test_weak_padding_oracle_recovers_message():
    message = b"Meet at noon!!"
    target = WeakPaddingOracle(key=b"top-secret-key!!")
    # Deterministic IV for stable guess counts
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padder = padding.PKCS7(128).padder()
    data = padder.update(message) + padder.finalize()
    iv = b"0" * 16
    enc = Cipher(algorithms.AES(target.key), modes.CBC(iv)).encryptor()
    ciphertext = iv + enc.update(data) + enc.finalize()

    recovered, guesses = attack(ciphertext, target.padding_is_valid)
    assert recovered == message
    assert 16 <= guesses <= 16 * 256


def test_fixed_padding_oracle_blocks_attack():
    message = b"Meet at noon!!"
    target = FixedPaddingOracle(key=b"top-secret-key!!", mac_key=b"mac-key-16-bytes")
    ciphertext = target.encrypt(message)
    blob = ciphertext[:-32]

    def oracle(ct: bytes) -> bool:
        return target.padding_is_valid(ct + b"\x00" * 32)

    try:
        recovered, _ = attack(blob, oracle)
        assert recovered != message
    except RuntimeError:
        pass  # expected: oracle never confirms crafted padding
