"""
Avalanche effect tests.

A good cipher should change ~50% of output bits when 1 input bit changes.
"""

import os
from novocipher import encrypt_block


def hamming_distance_bits(a: bytes, b: bytes) -> int:
    """Count number of differing bits."""
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def flip_bit(data: bytes, bit_pos: int) -> bytes:
    """Flip a single bit in data."""
    arr = bytearray(data)
    arr[bit_pos // 8] ^= (1 << (bit_pos % 8))
    return bytes(arr)


class TestAvalanche:

    def test_plaintext_avalanche(self) -> None:
        """1-bit plaintext change -> ~50% ciphertext change."""
        key = os.urandom(16)
        total = 0.0
        count = 0
        for _ in range(10):
            pt = os.urandom(16)
            ct1 = encrypt_block(key, pt)
            for bit in range(0, 128, 16):
                ct2 = encrypt_block(key, flip_bit(pt, bit))
                total += hamming_distance_bits(ct1, ct2) / 128.0
                count += 1
        avg = total / count
        print(f"\n  Plaintext avalanche: {avg:.4f} ({avg*128:.1f}/128 bits)")
        assert 0.40 <= avg <= 0.60, f"Avalanche = {avg:.4f}"

    def test_key_avalanche(self) -> None:
        """1-bit key change -> ~50% ciphertext change."""
        pt = os.urandom(16)
        total = 0.0
        count = 0
        for _ in range(10):
            key = os.urandom(16)
            ct1 = encrypt_block(key, pt)
            for bit in range(0, 128, 16):
                ct2 = encrypt_block(flip_bit(key, bit), pt)
                total += hamming_distance_bits(ct1, ct2) / 128.0
                count += 1
        avg = total / count
        print(f"\n  Key avalanche: {avg:.4f} ({avg*128:.1f}/128 bits)")
        assert 0.40 <= avg <= 0.60, f"Key avalanche = {avg:.4f}"

    def test_no_fixed_output_bits(self) -> None:
        """Every output bit must change at least once across input variations."""
        key = os.urandom(16)
        pt = os.urandom(16)
        ct_base = encrypt_block(key, pt)
        changed = bytearray(16)
        for bit in range(128):
            ct_new = encrypt_block(key, flip_bit(pt, bit))
            for j in range(16):
                changed[j] |= (ct_base[j] ^ ct_new[j])
        assert all(b == 0xFF for b in changed), "Some output bits never changed"
