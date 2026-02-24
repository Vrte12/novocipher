"""
Correctness tests: Decrypt(Encrypt(m)) == m
"""

import os
import pytest

from novocipher import (
    encrypt_block,
    decrypt_block,
    ctr_encrypt,
    ctr_decrypt,
    ecb_encrypt,
    ecb_decrypt,
    expand_key,
    encrypt_block_expanded,
    decrypt_block_expanded,
)


class TestBlockRoundtrip:

    def test_zero_key_zero_plaintext(self) -> None:
        key = b"\x00" * 16
        pt = b"\x00" * 16
        ct = encrypt_block(key, pt)
        assert ct != pt, "Ciphertext must differ from plaintext"
        recovered = decrypt_block(key, ct)
        assert recovered == pt

    def test_max_key_max_plaintext(self) -> None:
        key = b"\xff" * 16
        pt = b"\xff" * 16
        ct = encrypt_block(key, pt)
        assert ct != pt
        recovered = decrypt_block(key, ct)
        assert recovered == pt

    def test_single_bit_key(self) -> None:
        key = b"\x01" + b"\x00" * 15
        pt = b"\x00" * 16
        ct = encrypt_block(key, pt)
        recovered = decrypt_block(key, ct)
        assert recovered == pt

    def test_incrementing(self) -> None:
        key = bytes.fromhex("0123456789abcdef0123456789abcdef")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct = encrypt_block(key, pt)
        recovered = decrypt_block(key, ct)
        assert recovered == pt

    def test_random_roundtrips(self) -> None:
        for _ in range(30):
            key = os.urandom(16)
            pt = os.urandom(16)
            ct = encrypt_block(key, pt)
            recovered = decrypt_block(key, ct)
            assert recovered == pt

    def test_256bit_key(self) -> None:
        key = os.urandom(32)
        pt = os.urandom(16)
        ct = encrypt_block(key, pt)
        recovered = decrypt_block(key, ct)
        assert recovered == pt

    def test_deterministic(self) -> None:
        key = os.urandom(16)
        pt = os.urandom(16)
        ct1 = encrypt_block(key, pt)
        ct2 = encrypt_block(key, pt)
        assert ct1 == ct2

    def test_different_plaintexts_different_ciphertexts(self) -> None:
        key = os.urandom(16)
        pt1 = b"\x00" * 16
        pt2 = b"\x01" + b"\x00" * 15
        ct1 = encrypt_block(key, pt1)
        ct2 = encrypt_block(key, pt2)
        assert ct1 != ct2

    def test_expanded_key_api(self) -> None:
        key = os.urandom(16)
        pt = os.urandom(16)
        ek = expand_key(key)
        ct = encrypt_block_expanded(ek, pt)
        recovered = decrypt_block_expanded(ek, ct)
        assert recovered == pt


class TestCTRMode:

    @pytest.mark.parametrize("length", [0, 1, 5, 15, 16, 17, 31, 32, 100])
    def test_various_lengths(self, length: int) -> None:
        key = os.urandom(16)
        pt = os.urandom(length)
        ct = ctr_encrypt(key, pt)
        recovered = ctr_decrypt(key, ct)
        assert recovered == pt

    def test_deterministic_with_nonce(self) -> None:
        key = os.urandom(16)
        nonce = os.urandom(12)
        pt = b"Hello NovoCipher"
        ct1 = ctr_encrypt(key, pt, nonce=nonce)
        ct2 = ctr_encrypt(key, pt, nonce=nonce)
        assert ct1 == ct2


class TestECBMode:

    @pytest.mark.parametrize("length", [1, 15, 16, 17, 32, 48, 100])
    def test_various_lengths(self, length: int) -> None:
        key = os.urandom(16)
        pt = os.urandom(length)
        ct = ecb_encrypt(key, pt)
        recovered = ecb_decrypt(key, ct)
        assert recovered == pt


class TestEdgeCases:

    def test_invalid_plaintext_length(self) -> None:
        key = os.urandom(16)
        with pytest.raises(ValueError):
            encrypt_block(key, b"short")

    def test_invalid_key_length(self) -> None:
        with pytest.raises(ValueError):
            encrypt_block(b"short", b"\x00" * 16)
