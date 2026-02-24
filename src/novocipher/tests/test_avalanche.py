"""
Avalanche effect tests: 1-bit input change -> ~50% output change.
"""

import os
from novocipher import encrypt_block


def hamming_distance_bits(a: bytes, b: bytes) -> int:
    dist = 0
    for x, y in zip(a, b):
        dist += bin(x ^ y).count("1")
    return dist


def flip_bit(data: bytes, bit_pos: int) -> bytes:
    arr = bytearray(data)
    byte_idx = bit_pos // 8
    bit_idx = bit_pos % 8
    arr[byte_idx] ^= (1 << bit_idx)
    return bytes(arr)


class TestAvalanche:

    def test_plaintext_avalanche(self) -> None:
        key = os.urandom(16)
        total = 0.0
        count = 0
        for _ in range(10):
            pt = os.urandom(16)
            ct1 = encrypt_block(key, pt)
            for bit in range(0, 128, 16):
                pt2 = flip_bit(pt, bit)
                ct2 = encrypt_block(key, pt2)
                dist = hamming_distance_bits(ct1, ct2)
                total += dist / 128.0
                count += 1
        avg = total / count
        print(f"\n  Plaintext avalanche: {avg:.4f} ({avg*128:.1f}/128 bits)")
        assert 0.40 <= avg <= 0.60, f"Avalanche = {avg:.4f}"

    def test_key_avalanche(self) -> None:
        pt = os.urandom(16)
        total = 0.0
        count = 0
        for _ in range(10):
            key = os.urandom(16)
            ct1 = encrypt_block(key, pt)
            for bit in range(0, 128, 16):
                key2 = flip_bit(key, bit)
                ct2 = encrypt_block(key2, pt)
                dist = hamming_distance_bits(ct1, ct2)
                total += dist / 128.0
                count += 1
        avg = total / count
        print(f"\n  Key avalanche: {avg:.4f} ({avg*128:.1f}/128 bits)")
        assert 0.40 <= avg <= 0.60, f"Key avalanche = {avg:.4f}"
