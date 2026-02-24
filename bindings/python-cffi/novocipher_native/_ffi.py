"""
CFFI wrapper around libnovocipher C library.
"""

from __future__ import annotations

import os
import sys
import ctypes
from pathlib import Path


class NovoCipherNative:
    """
    High-performance NovoCipher using C backend via ctypes.

    This avoids CFFI compile step — loads the DLL/SO directly.
    """

    BLOCK_SIZE = 16
    NONCE_SIZE = 12

    def __init__(self, lib_path: str | None = None):
        """
        Load the C shared library.

        Args:
            lib_path: Path to libnovocipher.dll/.so/.dylib
                      If None, searches common locations.
        """
        if lib_path is None:
            lib_path = self._find_library()
        self._lib = ctypes.CDLL(lib_path)
        self._setup_functions()
        self._ek = None
        self._ek_buf = None

    def _find_library(self) -> str:
        """Search for the compiled C library."""
        base = Path(__file__).parent.parent.parent.parent
        candidates = [
            base / "core-c" / "build" / "novocipher.dll",
            base / "core-c" / "build" / "Release" / "novocipher.dll",
            base / "core-c" / "build" / "libnovocipher.so",
            base / "core-c" / "build" / "libnovocipher.dylib",
            # CMake NMake builds
            base / "core-c" / "build" / "novocipher_static.lib",
        ]
        for p in candidates:
            if p.exists():
                return str(p)

        # Try system paths
        try:
            if sys.platform == "win32":
                return ctypes.util.find_library("novocipher") or "novocipher.dll"
            else:
                return ctypes.util.find_library("novocipher") or "libnovocipher.so"
        except Exception:
            pass

        raise FileNotFoundError(
            "Cannot find libnovocipher. Build core-c/ first:\n"
            "  cd core-c && mkdir build && cd build && cmake .. && cmake --build ."
        )

    def _setup_functions(self):
        """Declare C function signatures."""
        # We use the struct as opaque bytes
        # nc_expanded_key_t is large (~1MB), we allocate it as raw bytes

        # nc_expand_key(key, key_len, ek) -> int
        self._lib.nc_expand_key.restype = ctypes.c_int
        self._lib.nc_expand_key.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.c_void_p,
        ]

        # nc_encrypt_block(ek, pt, ct) -> int
        self._lib.nc_encrypt_block.restype = ctypes.c_int
        self._lib.nc_encrypt_block.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
        ]

        # nc_decrypt_block(ek, ct, pt) -> int
        self._lib.nc_decrypt_block.restype = ctypes.c_int
        self._lib.nc_decrypt_block.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
        ]

        # nc_ctr_process(ek, nonce, input, output, len) -> int
        self._lib.nc_ctr_process.restype = ctypes.c_int
        self._lib.nc_ctr_process.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
        ]

        # nc_expanded_key_destroy(ek) -> void
        self._lib.nc_expanded_key_destroy.restype = None
        self._lib.nc_expanded_key_destroy.argtypes = [ctypes.c_void_p]

        # nc_version() -> char*
        self._lib.nc_version.restype = ctypes.c_char_p
        self._lib.nc_version.argtypes = []

    def version(self) -> str:
        """Get C library version."""
        return self._lib.nc_version().decode()

    def expand_key(self, key: bytes) -> None:
        """
        Expand master key. Must be called before encrypt/decrypt.

        Args:
            key: 16 bytes (128-bit) or 32 bytes (256-bit)
        """
        if len(key) not in (16, 32):
            raise ValueError(f"Key must be 16 or 32 bytes, got {len(key)}")

        # Allocate expanded key structure (~1MB)
        # Size: 8*256*256 (mul) + 8*256*256 (div) + 16 (ca) +
        #       21*16 (rk) + 21 (rc) + 4 (num_rounds) + padding
        EK_SIZE = 8 * 256 * 256 * 2 + 16 + 21 * 16 + 21 + 4 + 64
        self._ek_buf = (ctypes.c_uint8 * EK_SIZE)()
        self._ek = ctypes.cast(self._ek_buf, ctypes.c_void_p)

        key_arr = (ctypes.c_uint8 * len(key))(*key)
        rc = self._lib.nc_expand_key(key_arr, len(key), self._ek)
        if rc != 0:
            raise RuntimeError(f"Key expansion failed with code {rc}")

    def encrypt_block(self, plaintext: bytes) -> bytes:
        """Encrypt a single 16-byte block."""
        if self._ek is None:
            raise RuntimeError("Call expand_key() first")
        if len(plaintext) != 16:
            raise ValueError(f"Plaintext must be 16 bytes, got {len(plaintext)}")

        pt = (ctypes.c_uint8 * 16)(*plaintext)
        ct = (ctypes.c_uint8 * 16)()

        rc = self._lib.nc_encrypt_block(self._ek, pt, ct)
        if rc != 0:
            raise RuntimeError(f"Encryption failed with code {rc}")

        return bytes(ct)

    def decrypt_block(self, ciphertext: bytes) -> bytes:
        """Decrypt a single 16-byte block."""
        if self._ek is None:
            raise RuntimeError("Call expand_key() first")
        if len(ciphertext) != 16:
            raise ValueError(f"Ciphertext must be 16 bytes, got {len(ciphertext)}")

        ct = (ctypes.c_uint8 * 16)(*ciphertext)
        pt = (ctypes.c_uint8 * 16)()

        rc = self._lib.nc_decrypt_block(self._ek, ct, pt)
        if rc != 0:
            raise RuntimeError(f"Decryption failed with code {rc}")

        return bytes(pt)

    def ctr_encrypt(self, plaintext: bytes, nonce: bytes) -> bytes:
        """CTR mode encryption."""
        if self._ek is None:
            raise RuntimeError("Call expand_key() first")
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")

        n = (ctypes.c_uint8 * 12)(*nonce)
        inp = (ctypes.c_uint8 * len(plaintext))(*plaintext)
        out = (ctypes.c_uint8 * len(plaintext))()

        rc = self._lib.nc_ctr_process(self._ek, n, inp, out, len(plaintext))
        if rc != 0:
            raise RuntimeError(f"CTR encrypt failed with code {rc}")

        return nonce + bytes(out)

    def ctr_decrypt(self, ciphertext: bytes) -> bytes:
        """CTR mode decryption (nonce is first 12 bytes)."""
        if self._ek is None:
            raise RuntimeError("Call expand_key() first")
        if len(ciphertext) < 12:
            raise ValueError("Ciphertext too short")

        nonce = ciphertext[:12]
        data = ciphertext[12:]

        n = (ctypes.c_uint8 * 12)(*nonce)
        inp = (ctypes.c_uint8 * len(data))(*data)
        out = (ctypes.c_uint8 * len(data))()

        rc = self._lib.nc_ctr_process(self._ek, n, inp, out, len(data))
        if rc != 0:
            raise RuntimeError(f"CTR decrypt failed with code {rc}")

        return bytes(out)

    def destroy(self) -> None:
        """Securely erase key material from memory."""
        if self._ek is not None:
            self._lib.nc_expanded_key_destroy(self._ek)
            self._ek = None
            self._ek_buf = None

    def __del__(self):
        self.destroy()
