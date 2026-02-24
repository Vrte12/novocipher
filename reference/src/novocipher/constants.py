"""
NovoCipher algorithm constants.

Security relies ONLY on the key, not on secrecy of these constants
(Kerckhoffs's principle).
"""

# Block size in bytes (128 bits)
BLOCK_SIZE: int = 16

# Number of quasigroups in the palette
PALETTE_SIZE: int = 8

# Quasigroup order (byte-level operations: 0..255)
QG_ORDER: int = 256

# Number of rounds per key size
ROUNDS_128: int = 16
ROUNDS_256: int = 20

# Random walk steps for Latin Square generation
SHUFFLE_STEPS: int = 10_000

# Cellular automaton parameters
CA_CELLS: int = 16       # = BLOCK_SIZE (one cell per byte)
CA_STATES: int = 8       # = PALETTE_SIZE (selects quasigroup)
CA_COEFFS: tuple[int, int, int] = (5, 3, 7)  # Asymmetric coefficients

# Irreducible polynomial for GF(2^8): x^8 + x^4 + x^3 + x + 1
GF_POLY: int = 0x11B

# MDS matrix 4x4 for linear diffusion layer (ByteMix)
# Branch number = 5 (optimal for 4x4)
MDS_MATRIX: list[list[int]] = [
    [2, 3, 1, 7],
    [7, 2, 3, 1],
    [1, 7, 2, 3],
    [3, 1, 7, 2],
]
