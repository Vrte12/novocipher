"""
Utility functions: GF(2^8) arithmetic, data conversions.
"""

from __future__ import annotations

from novocipher.constants import GF_POLY


def gf_mul(a: int, b: int) -> int:
    """
    Multiply two elements in GF(2^8) with irreducible polynomial 0x11B.

    Args:
        a: First operand (0-255)
        b: Second operand (0-255)

    Returns:
        Product a * b in GF(2^8)
    """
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
    """Precompute full 256x256 GF(2^8) multiplication table."""
    return [[gf_mul(a, b) for b in range(256)] for a in range(256)]


# Global lookup table — computed once at import time
_GF_MUL_TABLE: list[list[int]] = _build_gf_mul_table()


def gf_mul_fast(a: int, b: int) -> int:
    """Fast GF(2^8) multiplication via precomputed table."""
    return _GF_MUL_TABLE[a][b]


def gf_inv(a: int) -> int:
    """
    Multiplicative inverse in GF(2^8) using Fermat's little theorem.

    a^(-1) = a^(254) in GF(2^8), since |GF(2^8)*| = 255.
    Returns 0 for input 0 (by convention).
    """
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
