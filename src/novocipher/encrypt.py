"""
NovoCipher block encryption.
"""

from __future__ import annotations

from novocipher.constants import BLOCK_SIZE, MDS_MATRIX
from novocipher.core import LatinSquare, ca_step
from novocipher.key_schedule import ExpandedKey, expand_key
from novocipher.utils import gf_mul_fast


def _qsub(
    state: list[int],
    palette: list[LatinSquare],
    ca_state: list[int],
    round_const: int,
) -> list[int]:
    """Quasigroup substitution (E-transformation) with dynamic palette."""
    n = len(state)
    result: list[int] = [0] * n

    qg_idx = ca_state[0]
    result[0] = palette[qg_idx].mul(round_const & 0xFF, state[0])

    for i in range(1, n):
        qg_idx = ca_state[i]
        result[i] = palette[qg_idx].mul(result[i - 1], state[i])

    return result


def _shift_rows(state: list[int]) -> list[int]:
    """Cyclic left-shift of rows in 4x4 column-major matrix."""
    s = state[:]
    # Row 1: left by 1
    s[1], s[5], s[9], s[13] = state[5], state[9], state[13], state[1]
    # Row 2: left by 2
    s[2], s[6], s[10], s[14] = state[10], state[14], state[2], state[6]
    # Row 3: left by 3 (= right by 1)
    s[3], s[7], s[11], s[15] = state[15], state[3], state[7], state[11]
    return s


def _mix_columns(state: list[int]) -> list[int]:
    """Multiply each column by MDS matrix in GF(2^8)."""
    result = state[:]
    for col in range(4):
        base = 4 * col
        a = [state[base], state[base + 1], state[base + 2], state[base + 3]]
        for row in range(4):
            val = 0
            for k in range(4):
                val ^= gf_mul_fast(MDS_MATRIX[row][k], a[k])
            result[base + row] = val
    return result


def _byte_mix(state: list[int]) -> list[int]:
    """ByteMix = ShiftRows + MixColumns."""
    return _mix_columns(_shift_rows(state))


def _key_add(state: list[int], round_key: bytes) -> list[int]:
    """XOR state with round key."""
    return [s ^ k for s, k in zip(state, round_key)]


def encrypt_block(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt a single 128-bit block.

    Args:
        key: 16 or 32 bytes
        plaintext: exactly 16 bytes

    Returns:
        16-byte ciphertext
    """
    if len(plaintext) != BLOCK_SIZE:
        raise ValueError(f"Plaintext must be {BLOCK_SIZE} bytes, got {len(plaintext)}")
    ek = expand_key(key)
    return encrypt_block_expanded(ek, plaintext)


def encrypt_block_expanded(ek: ExpandedKey, plaintext: bytes) -> bytes:
    """Encrypt block with pre-expanded key (faster for multiple blocks)."""
    if len(plaintext) != BLOCK_SIZE:
        raise ValueError(f"Plaintext must be {BLOCK_SIZE} bytes, got {len(plaintext)}")

    state = list(plaintext)
    ca_state = ek.ca_init[:]
    r = ek.num_rounds

    # Rounds 0 to R-2
    for t in range(r - 1):
        state = _qsub(state, ek.palette, ca_state, ek.round_constants[t])
        state = _byte_mix(state)
        state = _key_add(state, ek.round_keys[t])
        ca_state = ca_step(ca_state, ek.round_keys[t][0] & 0x07)

    # Final round (no ByteMix)
    t = r - 1
    state = _qsub(state, ek.palette, ca_state, ek.round_constants[t])
    state = _key_add(state, ek.round_keys[t])

    # Post-whitening
    state = _key_add(state, ek.round_keys[r])

    return bytes(state)
