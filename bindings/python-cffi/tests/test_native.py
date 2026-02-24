"""
Tests for Python-CFFI native bindings.

Requires: core-c/ to be built first (libnovocipher.dll/so)
"""

import os
import sys
import pytest
from pathlib import Path

# Check if C library is available
def _lib_available() -> bool:
    base = Path(__file__).parent.parent.parent.parent / "core-c" / "build"
    candidates = [
        base / "novocipher.dll",
        base / "Release" / "novocipher.dll",
        base / "libnovocipher.so",
        base / "libnovocipher.dylib",
    ]
    return any(p.exists() for p in candidates)


SKIP_MSG = "C library not built. Run: cd core-c && build.bat"
skip_if_no_lib = pytest.mark.skipif(not _lib_available(), reason=SKIP_MSG)


@skip_if_no_lib
class TestNativeBinding:

    def _make_cipher(self):
        from novocipher_native import NovoCipherNative
        return NovoCipherNative()

    def test_version(self) -> None:
        cipher = self._make_cipher()
        v = cipher.version()
        assert "0.1.0" in v
        cipher.destroy()

    def test_roundtrip(self) -> None:
        cipher = self._make_cipher()
        key = b"\x00" * 16
        cipher.expand_key(key)

        pt = b"\x00" * 16
        ct = cipher.encrypt_block(pt)
        assert ct != pt
        recovered = cipher.decrypt_block(ct)
        assert recovered == pt
        cipher.destroy()

    def test_cross_validation_tv1(self) -> None:
        """Must match Python reference: TV1 zero/zero."""
        cipher = self._make_cipher()
        cipher.expand_key(b"\x00" * 16)
        ct = cipher.encrypt_block(b"\x00" * 16)
        # This hex must match Python output exactly
        assert ct.hex() == "42140ab8f4237832eed6e168c4548315", \
            f"TV1 mismatch: {ct.hex()}"
        cipher.destroy()

    def test_cross_validation_tv3(self) -> None:
        """Must match Python reference: TV3 single-bit key."""
        cipher = self._make_cipher()
        cipher.expand_key(b"\x01" + b"\x00" * 15)
        ct = cipher.encrypt_block(b"\x00" * 16)
        assert ct.hex() == "1f5f21c285e425c00e28a6e7c00218c0", \
            f"TV3 mismatch: {ct.hex()}"
        cipher.destroy()

    def test_ctr_mode(self) -> None:
        cipher = self._make_cipher()
        cipher.expand_key(os.urandom(16))

        nonce = os.urandom(12)
        msg = b"Hello NovoCipher native binding!"

        ct = cipher.ctr_encrypt(msg, nonce)
        recovered = cipher.ctr_decrypt(ct)
        assert recovered == msg
        cipher.destroy()

    def test_multiple_blocks(self) -> None:
        cipher = self._make_cipher()
        cipher.expand_key(os.urandom(16))

        for _ in range(100):
            pt = os.urandom(16)
            ct = cipher.encrypt_block(pt)
            dec = cipher.decrypt_block(ct)
            assert dec == pt
        cipher.destroy()

    def test_throughput(self) -> None:
        """Benchmark: should be much faster than pure Python."""
        import time
        cipher = self._make_cipher()
        cipher.expand_key(os.urandom(16))

        n = 10000
        blocks = [os.urandom(16) for _ in range(n)]

        t0 = time.perf_counter()
        for b in blocks:
            cipher.encrypt_block(b)
        t1 = time.perf_counter()

        elapsed = t1 - t0
        kbs = (n * 16) / elapsed / 1024
        print(f"\n  Native throughput: {kbs:.1f} KB/s ({n} blocks in {elapsed:.3f}s)")
        cipher.destroy()
