"""
NovoCipher - A novel block cipher based on quasigroup operations
with CA-driven dynamic palette switching.

Quick start:
    import os
    from novocipher import encrypt_block, decrypt_block

    key = os.urandom(16)
    ct = encrypt_block(key, b'\x00' * 16)
    pt = decrypt_block(key, ct)

For arbitrary-length data use CTR mode:
    from novocipher import ctr_encrypt, ctr_decrypt

    ct = ctr_encrypt(key, b"Hello, World!")
    pt = ctr_decrypt(key, ct)
"""

from novocipher.encrypt import encrypt_block, encrypt_block_expanded
from novocipher.decrypt import decrypt_block, decrypt_block_expanded
from novocipher.modes import (
    ctr_encrypt,
    ctr_decrypt,
    ctr_encrypt_expanded,
    ctr_decrypt_expanded,
    ecb_encrypt,
    ecb_decrypt,
)
from novocipher.key_schedule import expand_key, ExpandedKey

__version__ = "0.1.0"

__all__ = [
    "encrypt_block",
    "encrypt_block_expanded",
    "decrypt_block",
    "decrypt_block_expanded",
    "ctr_encrypt",
    "ctr_decrypt",
    "ctr_encrypt_expanded",
    "ctr_decrypt_expanded",
    "ecb_encrypt",
    "ecb_decrypt",
    "expand_key",
    "ExpandedKey",
]
