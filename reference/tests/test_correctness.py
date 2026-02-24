"""
Core correctness tests: Decrypt(Encrypt(m)) == m for all inputs.
"""

import os
import pytest

from novocipher import (
    encrypt_block,
    decrypt_block,
    expand_key,
    encrypt_block_expanded,
    decrypt_block_expanded,
)


class TestBlockRoundtrip:
    """Verify that encrypt-decrypt roundtrip is the identity function."""

    def test_zero_key_zero_plaintext(self) -> None:
        key = b"\x00" * 16
        pt = b"\x00" * 16
        ct = encrypt_block(key, pt)
        assert ct != pt, "Ciphertext must differ from plaintext"
        assert decrypt_block(key, ct) == pt

    def test_max_key_max_plaintext(self) -> None:
        key = b"\xff" * 16
        pt = b"\xff" * 16
        ct = encrypt_block(key, pt)
        assert ct != pt
        assert decrypt_block(key, ct) == pt

    def test_single_bit_key(self) -> None:
        key = b"\x01" + b"\x00" * 15
        pt = b"\x00" * 16
        assert decrypt_block(key, encrypt_block(key, pt)) == pt

    def test_incrementing(self) -> None:
        key = bytes.fromhex("0123456789abcdef0123456789abcdef")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        assert decrypt_block(key, encrypt_block(key, pt)) == pt

    @pytest.mark.parametrize("_", range(30))
    def test_random_roundtrips(self, _: int) -> None:
        key = os.urandom(16)
        pt = os.urandom(16)
        assert decrypt_block(key, encrypt_block(key, pt)) == pt

    def test_256bit_key(self) -> None:
        key = os.urandom(32)
        pt = os.urandom(16)
        assert decrypt_block(key, encrypt_block(key, pt)) == pt

    def test_deterministic(self) -> None:
        key = os.urandom(16)
        pt = os.urandom(16)
        assert encrypt_block(key, pt) == encrypt_block(key, pt)

    def test_different_plaintexts_different_ciphertexts(self) -> None:
        key = os.urandom(16)
        ct1 = encrypt_block(key, b"\x00" * 16)
        ct2 = encrypt_block(key, b"\x01" + b"\x00" * 15)
        assert ct1 != ct2

    def test_expanded_key_api(self) -> None:
        key = os.urandom(16)
        pt = os.urandom(16)
        ek = expand_key(key)
        ct = encrypt_block_expanded(ek, pt)
        assert decrypt_block_expanded(ek, ct) == pt
