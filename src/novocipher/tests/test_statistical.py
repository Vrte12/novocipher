"""
Basic statistical tests on cipher output.
"""

import math
import pytest

from novocipher import expand_key, encrypt_block_expanded


@pytest.mark.statistical
class TestStatistical:

    def _generate_output(self, n_bytes: int) -> bytes:
        key = bytes.fromhex("0123456789abcdef0123456789abcdef")
        ek = expand_key(key)
        result = bytearray()
        blocks_needed = (n_bytes + 15) // 16
        for i in range(blocks_needed):
            pt = i.to_bytes(16, "big")
            ct = encrypt_block_expanded(ek, pt)
            result.extend(ct)
        return bytes(result[:n_bytes])

    def test_byte_frequency(self) -> None:
        data = self._generate_output(256 * 50)
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        expected = len(data) / 256.0
        chi_sq = sum((c - expected) ** 2 / expected for c in counts)
        print(f"\n  Chi-squared: {chi_sq:.1f}")
        assert chi_sq < 400

    def test_bit_balance(self) -> None:
        data = self._generate_output(5000)
        ones = sum(bin(b).count("1") for b in data)
        total = len(data) * 8
        ratio = ones / total
        print(f"\n  Bit ratio: {ratio:.4f}")
        assert 0.47 <= ratio <= 0.53

    def test_entropy(self) -> None:
        data = self._generate_output(50000)
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        n = len(data)
        entropy = 0.0
        for c in counts:
            if c > 0:
                p = c / n
                entropy -= p * math.log2(p)
        print(f"\n  Entropy: {entropy:.4f} bits/byte")
        assert entropy >= 7.98
