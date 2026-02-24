"""
GF(2^8) arithmetic and data conversion utilities.
"""

from __future__ import annotations
from novocipher.constants import GF_POLY


def gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^8) with polynomial 0x11B."""
    result = 0
    aa = a & 0xFF
    bb = b & 0xFF
    for _ in range(8):
        if bb & 1:
            result ^= aa
        carry = aa & 0x80
        aa = (aa << 1) & 0xFF
        if carry:
            aa ^= GF_POLY & 0xFF
        bb >>= 1
    return result


def _build_gf_mul_table() -> list[list[int]]:
    """Precompute full GF(2^8) multiplication table (64KB)."""
    return [[gf_mul(a, b) for b in range(256)] for a in range(256)]


_GF_MUL_TABLE: list[list[int]] = _build_gf_mul_table()


def gf_mul_fast(a: int, b: int) -> int:
    """Fast GF(2^8) multiply via lookup table."""
    return _GF_MUL_TABLE[a][b]


def gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8) using Fermat little theorem."""
    if a == 0:
        return 0
    result = 1
    base = a
    exp = 254
    while exp > 0:
        if exp & 1:
            result = gf_mul_fast(result, base)
        base = gf_mul_fast(base, base)
        exp >>= 1
    return result
