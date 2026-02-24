"""
Test vector generation and validation.

These vectors are the canonical reference. All implementations
(C, Rust, WASM, Go, Java) MUST produce identical results.
"""

import json
import os
import pytest
from pathlib import Path

from novocipher import encrypt_block, decrypt_block


VECTORS_128 = [
    {"name": "TV1_zero_zero",
     "key": "00" * 16,
     "plaintext": "00" * 16},
    {"name": "TV2_max_max",
     "key": "ff" * 16,
     "plaintext": "ff" * 16},
    {"name": "TV3_single_bit_key",
     "key": "01" + "00" * 15,
     "plaintext": "00" * 16},
    {"name": "TV4_incrementing",
     "key": "0123456789abcdef0123456789abcdef",
     "plaintext": "00112233445566778899aabbccddeeff"},
    {"name": "TV5_random",
     "key": "deadbeefcafebabe1234567890abcdef",
     "plaintext": "fedcba9876543210fedcba9876543210"},
]


class TestVectors:

    @pytest.mark.parametrize("vector", VECTORS_128, ids=lambda v: v["name"])
    def test_roundtrip(self, vector: dict) -> None:
        key = bytes.fromhex(vector["key"])
        pt = bytes.fromhex(vector["plaintext"])
        ct = encrypt_block(key, pt)
        assert decrypt_block(key, ct) == pt

    @pytest.mark.parametrize("vector", VECTORS_128, ids=lambda v: v["name"])
    def test_ciphertext_not_plaintext(self, vector: dict) -> None:
        key = bytes.fromhex(vector["key"])
        pt = bytes.fromhex(vector["plaintext"])
        ct = encrypt_block(key, pt)
        assert ct != pt

    def test_generate_vectors_file(self, tmp_path: Path) -> None:
        """Generate test vectors JSON for cross-implementation validation."""
        vectors = []
        for v in VECTORS_128:
            key = bytes.fromhex(v["key"])
            pt = bytes.fromhex(v["plaintext"])
            ct = encrypt_block(key, pt)
            vectors.append({
                "name": v["name"],
                "key_hex": v["key"],
                "plaintext_hex": v["plaintext"],
                "ciphertext_hex": ct.hex(),
                "key_bits": 128,
            })

        output = tmp_path / "test-vectors.json"
        with open(output, "w") as f:
            json.dump(vectors, f, indent=2)

        # Verify written file
        with open(output) as f:
            loaded = json.load(f)
        assert len(loaded) == len(VECTORS_128)

        # Print for manual inspection
        for v in vectors:
            print(f"\n  {v['name']}:")
            print(f"    Key: {v['key_hex']}")
            print(f"    PT:  {v['plaintext_hex']}")
            print(f"    CT:  {v['ciphertext_hex']}")
