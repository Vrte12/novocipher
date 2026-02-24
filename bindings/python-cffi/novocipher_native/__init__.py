"""
NovoCipher native bindings — uses C shared library via CFFI.

Much faster than pure Python reference implementation.

Usage:
    from novocipher_native import NovoCipherNative

    cipher = NovoCipherNative()
    cipher.expand_key(key_bytes_16_or_32)
    ct = cipher.encrypt_block(plaintext_16_bytes)
    pt = cipher.decrypt_block(ct)
    cipher.destroy()  # Securely erase key material
"""

from novocipher_native._ffi import NovoCipherNative

__all__ = ["NovoCipherNative"]
