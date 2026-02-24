"""
NovoCipher block decryption.

Applies all encryption operations in reverse order:
- KeyAdd reversed by same XOR (self-inverse)
- ByteMix reversed by InvMixColumns + InvShiftRows
- QSub reversed by quasigroup left-division
- CA states are pre-computed forward (CA is not inverted, just replayed)
"""

from __future__ import annotations

from novocipher.constants import BLOCK_SIZE, MDS_MATRIX
from novocipher.core import LatinSquare, ca_step
from novocipher.key_schedule import ExpandedKey, expand_key
from novocipher.utils import gf_mul_fast, gf_inv


# ================================================================
# Inverse MDS matrix (computed once, cached)
# ================================================================

_INV_MDS_CACHE: list[list[int]] | None = None


def _compute_inverse_mds() -> list[list[int]]:
    """Compute M^{-1} via Gauss-Jordan elimination in GF(2^8)."""
    n = 4
    # Augmented matrix [M | I]
    aug: list[list[int]] = [[0] * (2 * n) for _ in range(n)]
    for i in range(n):
        for j in range(n):
            aug[i][j] = MDS_MATRIX[i][j]
        aug[i][n + i] = 1

    # Forward elimination with pivoting
    for col in range(n):
        pivot = -1
        for row in range(col, n):
            if aug[row][col] != 0:
                pivot = row
                break
        if pivot == -1:
            raise ValueError("MDS matrix is singular!")
        aug[col], aug[pivot] = aug[pivot], aug[col]

        # Normalize pivot row
        inv_pivot = gf_inv(aug[col][col])
        for j in range(2 * n):
            aug[col][j] = gf_mul_fast(aug[col][j], inv_pivot)

        # Eliminate column in other rows
        for row in range(n):
            if row == col:
                continue
            factor = aug[row][col]
            if factor == 0:
                continue
            for j in range(2 * n):
                aug[row][j] ^= gf_mul_fast(factor, aug[col][j])

    return [[aug[i][n + j] for j in range(n)] for i in range(n)]


def _get_inv_mds() -> list[list[int]]:
    """Get cached inverse MDS matrix."""
    global _INV_MDS_CACHE
    if _INV_MDS_CACHE is None:
        _INV_MDS_CACHE = _compute_inverse_mds()
    return _INV_MDS_CACHE


# ================================================================
# Inverse round components
# ================================================================

def _qsub_inv(
    state: list[int],
    palette: list[LatinSquare],
    ca_state: list[int],
    round_const: int,
) -> list[int]:
    """
    Inverse quasigroup substitution using left division.

    Forward:  e[0] = rc * b[0],  e[i] = e[i-1] * b[i]
    Inverse:  b[0] = rc \\ e[0],  b[i] = e[i-1] \\ e[i]

    Process from last byte to first: this is safe because
    the e[i-1] values are the encrypted state bytes which
    we have not yet modified when processing byte i.
    """
    n = len(state)
    result: list[int] = [0] * n

    # Bytes n-1 down to 1
    for i in range(n - 1, 0, -1):
        qg_idx = ca_state[i]
        result[i] = palette[qg_idx].div(state[i - 1], state[i])

    # First byte
    qg_idx = ca_state[0]
    result[0] = palette[qg_idx].div(round_const & 0xFF, state[0])

    return result


def _inv_shift_rows(state: list[int]) -> list[int]:
    """Inverse ShiftRows: cyclic right-shift of rows."""
    s = state[:]
    # Row 1: right by 1
    s[1], s[5], s[9], s[13] = state[13], state[1], state[5], state[9]
    # Row 2: right by 2
    s[2], s[6], s[10], s[14] = state[10], state[14], state[2], state[6]
    # Row 3: right by 3 (= left by 1)
    s[3], s[7], s[11], s[15] = state[7], state[11], state[15], state[3]
    return s


def _inv_mix_columns(state: list[int]) -> list[int]:
    """Multiply each column by inverse MDS matrix in GF(2^8)."""
    inv_mds = _get_inv_mds()
    result = state[:]
    for col in range(4):
        base = 4 * col
        a = [state[base], state[base + 1], state[base + 2], state[base + 3]]
        for row in range(4):
            val = 0
            for k in range(4):
                val ^= gf_mul_fast(inv_mds[row][k], a[k])
            result[base + row] = val
    return result


def _inv_byte_mix(state: list[int]) -> list[int]:
    """Inverse ByteMix = InvMixColumns + InvShiftRows."""
    return _inv_shift_rows(_inv_mix_columns(state))


def _key_add(state: list[int], round_key: bytes) -> list[int]:
    """XOR — self-inverse operation."""
    return [s ^ k for s, k in zip(state, round_key)]


# ================================================================
# Main decryption functions
# ================================================================

def decrypt_block(key: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt a single 128-bit block.

    Args:
        key: Master key — 16 or 32 bytes
        ciphertext: Exactly 16 bytes

    Returns:
        16-byte plaintext
    """
    if len(ciphertext) != BLOCK_SIZE:
        raise ValueError(
            f"Ciphertext must be {BLOCK_SIZE} bytes, got {len(ciphertext)}"
        )
    ek = expand_key(key)
    return decrypt_block_expanded(ek, ciphertext)


def decrypt_block_expanded(ek: ExpandedKey, ciphertext: bytes) -> bytes:
    """Decrypt block with pre-expanded key."""
    if len(ciphertext) != BLOCK_SIZE:
        raise ValueError(
            f"Ciphertext must be {BLOCK_SIZE} bytes, got {len(ciphertext)}"
        )

    r = ek.num_rounds

    # Pre-compute all CA states (forward direction)
    ca_states: list[list[int]] = [ek.ca_init[:]]
    ca = ek.ca_init[:]
    for t in range(r - 1):
        ca = ca_step(ca, ek.round_keys[t][0] & 0x07)
        ca_states.append(ca[:])

    state = list(ciphertext)

    # Undo post-whitening
    state = _key_add(state, ek.round_keys[r])

    # Undo final round (QSub + KeyAdd, no ByteMix)
    t = r - 1
    state = _key_add(state, ek.round_keys[t])
    state = _qsub_inv(state, ek.palette, ca_states[t], ek.round_constants[t])

    # Undo rounds R-2 down to 0
    for t in range(r - 2, -1, -1):
        state = _key_add(state, ek.round_keys[t])
        state = _inv_byte_mix(state)
        state = _qsub_inv(state, ek.palette, ca_states[t], ek.round_constants[t])

    return bytes(state)
