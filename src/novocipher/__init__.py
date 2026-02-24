"""
NovoCipher - block cipher based on quasigroups + cellular automata.
"""

from novocipher.encrypt import encrypt_block, encrypt_block_expanded
from novocipher.decrypt import decrypt_block, decrypt_block_expanded
from novocipher.modes import (
    ctr_encrypt,
    ctr_decrypt,
    ecb_encrypt,
    ecb_decrypt,
    ctr_encrypt_expanded,
    ctr_decrypt_expanded,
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
    "ecb_encrypt",
    "ecb_decrypt",
    "ctr_encrypt_expanded",
    "ctr_decrypt_expanded",
    "expand_key",
    "ExpandedKey",
]