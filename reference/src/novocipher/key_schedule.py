"""
Key Schedule: derives all round materials from master key.

From a single key, deterministically generates:
1. Palette of 8 quasigroups (Latin Squares of order 256)
2. Initial CA state (16 cells, each in {0..7})
3. Round keys (16 bytes each)
4. Round constants (1 byte each)
"""

from __future__ import annotations

import hashlib

from novocipher.constants import (
    BLOCK_SIZE,
    CA_CELLS,
    CA_STATES,
    PALETTE_SIZE,
    ROUNDS_128,
    ROUNDS_256,
)
from novocipher.core import PRNG, LatinSquare, generate_latin_square


class ExpandedKey:
    """Container for all key-derived material."""

    __slots__ = (
        "palette",
        "ca_init",
        "round_keys",
        "round_constants",
        "num_rounds",
    )

    def __init__(
        self,
        palette: list[LatinSquare],
        ca_init: list[int],
        round_keys: list[bytes],
        round_constants: list[int],
        num_rounds: int,
    ) -> None:
        self.palette: list[LatinSquare] = palette
        self.ca_init: list[int] = ca_init
        self.round_keys: list[bytes] = round_keys
        self.round_constants: list[int] = round_constants
        self.num_rounds: int = num_rounds


def expand_key(key: bytes) -> ExpandedKey:
    """
    Expand master key into all round materials.

    Args:
        key: Master key — 16 bytes (128-bit) or 32 bytes (256-bit)

    Returns:
        ExpandedKey with palette, CA init state, round keys, round constants

    Raises:
        ValueError: If key length is not 16 or 32 bytes
    """
    key_bits = len(key) * 8

    if key_bits == 128:
        num_rounds = ROUNDS_128
    elif key_bits == 256:
        num_rounds = ROUNDS_256
    else:
        raise ValueError(
            f"Key must be 16 or 32 bytes, got {len(key)}"
        )

    # 1. Generate palette of quasigroups
    palette: list[LatinSquare] = []
    for i in range(PALETTE_SIZE):
        seed = hashlib.sha256(
            key + b"NOVOCIPHER_QG_" + i.to_bytes(1, "big")
        ).digest()
        prng = PRNG(seed)
        ls = generate_latin_square(prng)
        palette.append(ls)

    # 2. Generate CA initial state
    ca_seed = hashlib.sha256(key + b"NOVOCIPHER_CA_INIT").digest()
    ca_init: list[int] = [b % CA_STATES for b in ca_seed[:CA_CELLS]]

    # 3. Generate round keys and constants
    round_keys: list[bytes] = []
    round_constants: list[int] = []

    for t in range(num_rounds + 1):  # +1 for post-whitening key
        rk_hash = hashlib.sha256(
            key + b"NOVOCIPHER_RK_" + t.to_bytes(4, "big")
        ).digest()
        round_keys.append(rk_hash[:BLOCK_SIZE])
        round_constants.append(rk_hash[BLOCK_SIZE] & 0xFF)

    return ExpandedKey(
        palette=palette,
        ca_init=ca_init,
        round_keys=round_keys,
        round_constants=round_constants,
        num_rounds=num_rounds,
    )
