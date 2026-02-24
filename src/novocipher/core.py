"""
Core primitives: PRNG, LatinSquare (quasigroup), cellular automaton.
"""

from __future__ import annotations

import hashlib
import struct

from novocipher.constants import (
    CA_COEFFS,
    CA_STATES,
    QG_ORDER,
    SHUFFLE_STEPS,
)


class PRNG:
    """Deterministic PRNG based on SHA-256 counter mode."""

    def __init__(self, seed: bytes) -> None:
        self._seed = hashlib.sha256(seed).digest()
        self._counter: int = 0
        self._buffer: bytes = b""
        self._pos: int = 0

    def _refill(self) -> None:
        data = self._seed + struct.pack("<Q", self._counter)
        self._buffer = hashlib.sha256(data).digest()
        self._counter += 1
        self._pos = 0

    def next_byte(self) -> int:
        if self._pos >= len(self._buffer):
            self._refill()
        val = self._buffer[self._pos]
        self._pos += 1
        return val

    def next_int(self, upper: int) -> int:
        """Uniform random int in [0, upper) via rejection sampling."""
        if upper <= 0:
            raise ValueError("upper must be positive")
        if upper == 1:
            return 0
        bits_needed = (upper - 1).bit_length()
        byte_count = (bits_needed + 7) // 8
        mask = (1 << bits_needed) - 1
        while True:
            val = 0
            for _ in range(byte_count):
                val = (val << 8) | self.next_byte()
            val &= mask
            if val < upper:
                return val


class LatinSquare:
    """
    Latin Square of order n = quasigroup Cayley table.
    Supports mul (a*b) and div (a\\b).
    """

    def __init__(self, table: list[list[int]]) -> None:
        self.n: int = len(table)
        self.mul_table: list[list[int]] = [row[:] for row in table]
        # Build left-division table: div[a][b] = c such that mul[a][c] = b
        self.div_table: list[list[int]] = [[0] * self.n for _ in range(self.n)]
        for a in range(self.n):
            for c in range(self.n):
                b = self.mul_table[a][c]
                self.div_table[a][b] = c

    def mul(self, a: int, b: int) -> int:
        """Quasigroup multiplication a * b."""
        return self.mul_table[a][b]

    def div(self, a: int, b: int) -> int:
        """Left division: a \\ b = c such that a * c = b."""
        return self.div_table[a][b]

    def verify(self) -> bool:
        """Check that this is a valid Latin square."""
        n = self.n
        expected = list(range(n))
        for row in self.mul_table:
            if sorted(row) != expected:
                return False
        for col_idx in range(n):
            column = [self.mul_table[row][col_idx] for row in range(n)]
            if sorted(column) != expected:
                return False
        return True


def generate_latin_square(
    prng: PRNG,
    order: int = QG_ORDER,
    steps: int = SHUFFLE_STEPS,
) -> LatinSquare:
    """
    Generate pseudo-random Latin Square via row/col swaps + relabeling.
    Starts from cyclic LS: T[a][b] = (a+b) mod n.
    """
    n = order

    # Step 1: Cyclic Latin Square
    table: list[list[int]] = [
        [(a + b) % n for b in range(n)]
        for a in range(n)
    ]

    # Step 2: Random shuffling (preserves Latin property)
    for _ in range(steps):
        op = prng.next_int(3)

        if op == 0:
            # Swap two random rows
            r1 = prng.next_int(n)
            r2 = prng.next_int(n)
            if r1 != r2:
                table[r1], table[r2] = table[r2], table[r1]

        elif op == 1:
            # Swap two random columns
            c1 = prng.next_int(n)
            c2 = prng.next_int(n)
            if c1 != c2:
                for row in table:
                    row[c1], row[c2] = row[c2], row[c1]

        else:
            # Relabel: swap two symbols throughout
            s1 = prng.next_int(n)
            s2 = prng.next_int(n)
            if s1 != s2:
                for row in table:
                    for i in range(n):
                        if row[i] == s1:
                            row[i] = s2
                        elif row[i] == s2:
                            row[i] = s1

    return LatinSquare(table)


def ca_step(state: list[int], round_const: int = 0) -> list[int]:
    """
    One step of cellular automaton evolution.
    Rule: w'[i] = (5*w[i-1] + 3*w[i] + 7*w[i+1] + rc) mod 8
    Boundary: cyclic.
    """
    length = len(state)
    c0, c1, c2 = CA_COEFFS
    new_state: list[int] = [0] * length

    for i in range(length):
        left = state[(i - 1) % length]
        center = state[i]
        right = state[(i + 1) % length]
        new_state[i] = (
            left * c0 + center * c1 + right * c2 + round_const
        ) % CA_STATES

    return new_state
