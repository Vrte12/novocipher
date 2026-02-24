"""
Basic statistical tests on cipher output.

For full NIST SP 800-22 testing, use tools/nist_runner/.
"""

import math
import pytest

from novocipher import expand_key, encrypt_block_expanded


@pytest.mark.statistical
class TestStatistical:

    def _generate_output(self, n_bytes: int) -> bytes:
        """Generate cipher output by encrypting sequential counters."""
        key = bytes.fromhex("0123456789abcdef0123456789abcdef")
        ek = expand_key(key)
        result = bytearray()
        for i in range((n_bytes + 15) // 16):
            pt = i.to_bytes(16, "big")
            result.extend(encrypt_block_expanded(ek, pt))
        return bytes(result[:n_bytes])

    def test_byte_frequency(self) -> None:
        """Chi-squared test for uniform byte distribution."""
        data = self._generate_output(256 * 50)
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        expected = len(data) / 256.0
        chi_sq = sum((c - expected) ** 2 / expected for c in counts)
        print(f"\n  Chi-squared: {chi_sq:.1f} (threshold: 400)")
        assert chi_sq < 400

    def test_bit_balance(self) -> None:
        """Roughly equal number of 0s and 1s."""
        data = self._generate_output(5000)
        ones = sum(bin(b).count("1") for b in data)
        ratio = ones / (len(data) * 8)
        print(f"\n  Bit ratio: {ratio:.4f}")
        assert 0.47 <= ratio <= 0.53

    def test_entropy(self) -> None:
        """Shannon entropy >= 7.98 bits/byte."""
        data = self._generate_output(50000)
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        n = len(data)
        entropy = -sum(
            (c / n) * math.log2(c / n) for c in counts if c > 0
        )
        print(f"\n  Entropy: {entropy:.4f} bits/byte")
        assert entropy >= 7.98

    def test_autocorrelation(self) -> None:
        """Serial correlation should be near zero."""
        data = self._generate_output(5000)
        n = len(data)
        mean = sum(data) / n
        num = sum((data[i] - mean) * (data[i+1] - mean) for i in range(n-1))
        den = sum((d - mean) ** 2 for d in data)
        corr = num / den if den != 0 else 0
        print(f"\n  Autocorrelation: {corr:.4f}")
        assert abs(corr) < 0.05
