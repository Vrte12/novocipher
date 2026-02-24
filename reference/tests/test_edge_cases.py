"""
Edge case and error handling tests.
"""

import os
import pytest

from novocipher import encrypt_block, decrypt_block, ctr_encrypt, ctr_decrypt
from novocipher.key_schedule import expand_key


class TestInvalidInputs:

    def test_short_plaintext(self) -> None:
        with pytest.raises(ValueError, match="16 bytes"):
            encrypt_block(os.urandom(16), b"short")

    def test_long_plaintext(self) -> None:
        with pytest.raises(ValueError, match="16 bytes"):
            encrypt_block(os.urandom(16), b"x" * 17)

    def test_short_key(self) -> None:
        with pytest.raises(ValueError, match="16 or 32"):
            encrypt_block(b"shortkey", b"\x00" * 16)

    def test_wrong_key_length_24(self) -> None:
        with pytest.raises(ValueError, match="16 or 32"):
            encrypt_block(b"x" * 24, b"\x00" * 16)

    def test_short_ciphertext(self) -> None:
        with pytest.raises(ValueError, match="16 bytes"):
            decrypt_block(os.urandom(16), b"short")

    def test_ctr_invalid_nonce_length(self) -> None:
        with pytest.raises(ValueError, match="12 bytes"):
            ctr_encrypt(os.urandom(16), b"data", nonce=b"short")

    def test_ctr_too_short_ciphertext(self) -> None:
        with pytest.raises(ValueError, match="12-byte nonce"):
            ctr_decrypt(os.urandom(16), b"short")


class TestQuasigroupValidity:

    def test_all_quasigroups_valid(self) -> None:
        """Every generated quasigroup must be a valid Latin square."""
        for _ in range(3):
            key = os.urandom(16)
            ek = expand_key(key)
            for i, ls in enumerate(ek.palette):
                assert ls.verify(), f"Quasigroup {i} is not a valid Latin square"

    def test_different_keys_different_quasigroups(self) -> None:
        """Different keys must produce different quasigroups."""
        ek1 = expand_key(b"\x00" * 16)
        ek2 = expand_key(b"\x01" + b"\x00" * 15)
        # Compare first quasigroup tables
        same = ek1.palette[0].mul_table == ek2.palette[0].mul_table
        assert not same, "Different keys produced identical quasigroups"
