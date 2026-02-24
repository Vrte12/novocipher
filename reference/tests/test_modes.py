"""
Tests for cipher modes of operation (CTR, ECB).
"""

import os
import pytest

from novocipher import (
    ctr_encrypt,
    ctr_decrypt,
    ctr_encrypt_expanded,
    ctr_decrypt_expanded,
    ecb_encrypt,
    ecb_decrypt,
    expand_key,
)


class TestCTRMode:

    @pytest.mark.parametrize("length", [0, 1, 5, 15, 16, 17, 31, 32, 100, 1000])
    def test_various_lengths(self, length: int) -> None:
        key = os.urandom(16)
        pt = os.urandom(length)
        ct = ctr_encrypt(key, pt)
        assert ctr_decrypt(key, ct) == pt

    def test_deterministic_with_nonce(self) -> None:
        key = os.urandom(16)
        nonce = os.urandom(12)
        pt = b"Hello NovoCipher"
        ct1 = ctr_encrypt(key, pt, nonce=nonce)
        ct2 = ctr_encrypt(key, pt, nonce=nonce)
        assert ct1 == ct2

    def test_different_nonce_different_output(self) -> None:
        key = os.urandom(16)
        pt = b"Hello NovoCipher"
        ct1 = ctr_encrypt(key, pt, nonce=os.urandom(12))
        ct2 = ctr_encrypt(key, pt, nonce=os.urandom(12))
        assert ct1 != ct2

    def test_expanded_key_ctr(self) -> None:
        key = os.urandom(16)
        ek = expand_key(key)
        pt = b"Test expanded CTR mode"
        nonce = os.urandom(12)
        ct = ctr_encrypt_expanded(ek, pt, nonce=nonce)
        assert ctr_decrypt_expanded(ek, ct) == pt


class TestECBMode:

    @pytest.mark.parametrize("length", [1, 15, 16, 17, 32, 48, 100])
    def test_various_lengths(self, length: int) -> None:
        key = os.urandom(16)
        pt = os.urandom(length)
        ct = ecb_encrypt(key, pt)
        assert ecb_decrypt(key, ct) == pt

    def test_identical_blocks_identical_output(self) -> None:
        """ECB weakness: same block -> same ciphertext."""
        key = os.urandom(16)
        block = os.urandom(16)
        pt = block + block  # Two identical blocks
        ct = ecb_encrypt(key, pt)
        # In ECB, identical plaintext blocks produce identical ciphertext blocks
        # (padding adds one more block, so check first two)
        assert ct[:16] == ct[16:32]
