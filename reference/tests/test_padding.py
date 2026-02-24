"""
Tests for PKCS#7 padding.
"""

import pytest
from novocipher.padding import pkcs7_pad, pkcs7_unpad


class TestPKCS7:

    @pytest.mark.parametrize("length", range(0, 33))
    def test_pad_unpad_roundtrip(self, length: int) -> None:
        data = bytes(range(length % 256)) * (length // 256 + 1)
        data = data[:length]
        padded = pkcs7_pad(data, 16)
        assert len(padded) % 16 == 0
        assert len(padded) >= length + 1
        assert pkcs7_unpad(padded, 16) == data

    def test_full_block_gets_extra_block(self) -> None:
        data = b"x" * 16
        padded = pkcs7_pad(data, 16)
        assert len(padded) == 32  # Full extra block of padding
        assert padded[16:] == b"\x10" * 16

    def test_invalid_padding_value_zero(self) -> None:
        with pytest.raises(ValueError):
            pkcs7_unpad(b"\x00" * 16, 16)

    def test_invalid_padding_value_too_large(self) -> None:
        with pytest.raises(ValueError):
            pkcs7_unpad(b"\x00" * 15 + b"\x11", 16)

    def test_invalid_padding_inconsistent(self) -> None:
        with pytest.raises(ValueError):
            pkcs7_unpad(b"\x00" * 14 + b"\x01\x02", 16)

    def test_empty_data_raises(self) -> None:
        with pytest.raises(ValueError):
            pkcs7_unpad(b"", 16)
