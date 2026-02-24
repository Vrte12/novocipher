"""PKCS#7 padding for block cipher modes."""

from __future__ import annotations


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    """
    Apply PKCS#7 padding.

    Adds 1 to block_size bytes, each equal to the padding length.
    """
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    """
    Remove and validate PKCS#7 padding.

    Raises:
        ValueError: If padding is invalid
    """
    if len(data) == 0:
        raise ValueError("Empty data")
    if len(data) % block_size != 0:
        raise ValueError("Data length not multiple of block size")
    pad_len = data[-1]
    if pad_len == 0 or pad_len > block_size:
        raise ValueError(f"Invalid padding value: {pad_len}")
    for i in range(pad_len):
        if data[-(i + 1)] != pad_len:
            raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad_len]
