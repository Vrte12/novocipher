"""
Block cipher modes: ECB (testing only) and CTR (recommended).
"""

from __future__ import annotations

import os
import struct

from novocipher.constants import BLOCK_SIZE
from novocipher.encrypt import encrypt_block_expanded
from novocipher.decrypt import decrypt_block_expanded
from novocipher.key_schedule import expand_key
from novocipher.padding import pkcs7_pad, pkcs7_unpad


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
    """ECB decryption."""
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext length must be multiple of block size")
    ek = expand_key(key)
    result = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i: i + BLOCK_SIZE]
        result.extend(decrypt_block_expanded(ek, block))
    return pkcs7_unpad(bytes(result), BLOCK_SIZE)


def ctr_encrypt(
    key: bytes,
    plaintext: bytes,
    nonce: bytes | None = None,
) -> bytes:
    """CTR mode encryption. Output: nonce(12) || ciphertext."""
    if nonce is None:
        nonce = os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("Nonce must be 12 bytes")

    ek = expand_key(key)
    result = bytearray()
    counter = 0

    for i in range(0, max(len(plaintext), 1), BLOCK_SIZE):
        if i >= len(plaintext):
            break
        counter_block = nonce + struct.pack(">I", counter)
        keystream = encrypt_block_expanded(ek, counter_block)
        chunk = plaintext[i: i + BLOCK_SIZE]
        for j in range(len(chunk)):
            result.append(chunk[j] ^ keystream[j])
        counter += 1
        if counter > 0xFFFFFFFF:
            raise OverflowError("CTR counter overflow")

    return nonce + bytes(result)


def ctr_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """CTR mode decryption. Input: nonce(12) || ciphertext."""
    if len(ciphertext) < 12:
        raise ValueError("Ciphertext too short (need 12-byte nonce)")

    nonce = ciphertext[:12]
    data = ciphertext[12:]

    ek = expand_key(key)
    result = bytearray()
    counter = 0

    for i in range(0, max(len(data), 1), BLOCK_SIZE):
        if i >= len(data):
            break
        counter_block = nonce + struct.pack(">I", counter)
        keystream = encrypt_block_expanded(ek, counter_block)
        chunk = data[i: i + BLOCK_SIZE]
        for j in range(len(chunk)):
            result.append(chunk[j] ^ keystream[j])
        counter += 1

    return bytes(result)
    
def ctr_encrypt_expanded(
    ek: ExpandedKey,
    plaintext: bytes,
    nonce: bytes | None = None,
) -> bytes:
    """CTR mode encryption using a pre-expanded key."""
    if nonce is None:
        nonce = os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("Nonce must be 12 bytes")

    result = bytearray()
    counter = 0

    for i in range(0, max(len(plaintext), 1), BLOCK_SIZE):
        if i >= len(plaintext):
            break
        counter_block = nonce + struct.pack(">I", counter)
        keystream = encrypt_block_expanded(ek, counter_block)
        chunk = plaintext[i: i + BLOCK_SIZE]
        for j in range(len(chunk)):
            result.append(chunk[j] ^ keystream[j])
        counter += 1
        if counter > 0xFFFFFFFF:
            raise OverflowError("CTR counter overflow")

    return nonce + bytes(result)


def ctr_decrypt_expanded(ek: ExpandedKey, ciphertext: bytes) -> bytes:
    """CTR mode decryption using a pre-expanded key."""
    if len(ciphertext) < 12:
        raise ValueError("Ciphertext too short (need 12-byte nonce)")

    nonce = ciphertext[:12]
    data = ciphertext[12:]
    result = bytearray()
    counter = 0

    for i in range(0, max(len(data), 1), BLOCK_SIZE):
        if i >= len(data):
            break
        counter_block = nonce + struct.pack(">I", counter)
        keystream = encrypt_block_expanded(ek, counter_block)
        chunk = data[i: i + BLOCK_SIZE]
        for j in range(len(chunk)):
            result.append(chunk[j] ^ keystream[j])
        counter += 1

    return bytes(result)