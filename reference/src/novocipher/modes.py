"""
Block cipher modes of operation.

- ECB: For testing ONLY (not secure for real data!)
- CTR: Recommended mode (turns block cipher into stream cipher)

Each mode has two variants:
- Standard: takes raw key bytes, expands internally
- Expanded: takes pre-expanded ExpandedKey (faster for multiple operations)
"""

from __future__ import annotations

import os
import struct

from novocipher.constants import BLOCK_SIZE
from novocipher.encrypt import encrypt_block_expanded
from novocipher.decrypt import decrypt_block_expanded
from novocipher.key_schedule import expand_key, ExpandedKey
from novocipher.padding import pkcs7_pad, pkcs7_unpad


# ================================================================
# ECB Mode (testing only!)
# ================================================================

def ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """ECB encryption with PKCS#7 padding. NOT SECURE for real use!"""
    ek = expand_key(key)
    padded = pkcs7_pad(plaintext, BLOCK_SIZE)
    result = bytearray()
    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i: i + BLOCK_SIZE]
        result.extend(encrypt_block_expanded(ek, block))
    return bytes(result)


def ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """ECB decryption with PKCS#7 unpadding."""
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext length must be multiple of block size")
    ek = expand_key(key)
    result = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i: i + BLOCK_SIZE]
        result.extend(decrypt_block_expanded(ek, block))
    return pkcs7_unpad(bytes(result), BLOCK_SIZE)


# ================================================================
# CTR Mode (recommended)
# ================================================================

def _ctr_process(
    ek: ExpandedKey,
    data: bytes,
    nonce: bytes,
) -> bytes:
    """Core CTR processing (same for encrypt and decrypt)."""
    result = bytearray()
    counter = 0

    for i in range(0, len(data), BLOCK_SIZE):
        counter_block = nonce + struct.pack(">I", counter)
        keystream = encrypt_block_expanded(ek, counter_block)
        chunk = data[i: i + BLOCK_SIZE]
        for j in range(len(chunk)):
            result.append(chunk[j] ^ keystream[j])
        counter += 1
        if counter > 0xFFFFFFFF:
            raise OverflowError("CTR counter overflow — message too long")

    return bytes(result)


def ctr_encrypt(
    key: bytes,
    plaintext: bytes,
    nonce: bytes | None = None,
) -> bytes:
    """
    CTR mode encryption.

    Output format: nonce (12 bytes) || ciphertext

    Args:
        key: Master key (16 or 32 bytes)
        plaintext: Data of any length (including empty)
        nonce: 12-byte nonce (random if not provided)

    Returns:
        nonce + encrypted data
    """
    if nonce is None:
        nonce = os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("Nonce must be 12 bytes")

    ek = expand_key(key)
    if len(plaintext) == 0:
        return nonce

    encrypted = _ctr_process(ek, plaintext, nonce)
    return nonce + encrypted


def ctr_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """
    CTR mode decryption.

    Input format: nonce (12 bytes) || ciphertext

    Args:
        key: Master key (16 or 32 bytes)
        ciphertext: nonce + encrypted data

    Returns:
        Decrypted plaintext
    """
    if len(ciphertext) < 12:
        raise ValueError("Ciphertext too short (need 12-byte nonce)")

    nonce = ciphertext[:12]
    data = ciphertext[12:]

    if len(data) == 0:
        return b""

    ek = expand_key(key)
    return _ctr_process(ek, data, nonce)


def ctr_encrypt_expanded(
    ek: ExpandedKey,
    plaintext: bytes,
    nonce: bytes | None = None,
) -> bytes:
    """CTR encryption with pre-expanded key (faster for multiple calls)."""
    if nonce is None:
        nonce = os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("Nonce must be 12 bytes")

    if len(plaintext) == 0:
        return nonce

    encrypted = _ctr_process(ek, plaintext, nonce)
    return nonce + encrypted


def ctr_decrypt_expanded(ek: ExpandedKey, ciphertext: bytes) -> bytes:
    """CTR decryption with pre-expanded key."""
    if len(ciphertext) < 12:
        raise ValueError("Ciphertext too short (need 12-byte nonce)")

    nonce = ciphertext[:12]
    data = ciphertext[12:]

    if len(data) == 0:
        return b""

    return _ctr_process(ek, data, nonce)
