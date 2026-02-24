"""
NovoCipher constants.
"""

BLOCK_SIZE: int = 16
PALETTE_SIZE: int = 8
QG_ORDER: int = 256
ROUNDS_128: int = 16
ROUNDS_256: int = 20
SHUFFLE_STEPS: int = 10000
CA_CELLS: int = 16
CA_STATES: int = 8
CA_COEFFS: tuple[int, int, int] = (5, 3, 7)
GF_POLY: int = 0x11B

MDS_MATRIX: list[list[int]] = [
    [2, 3, 1, 7],
    [7, 2, 3, 1],
    [1, 7, 2, 3],
    [3, 1, 7, 2],
]
