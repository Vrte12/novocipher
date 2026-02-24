"""
Generate official test vectors for NovoCipher.

Output: spec/test-vectors.json
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "reference", "src"))

from novocipher import encrypt_block


VECTORS = [
    {"name": "TV1_zero_zero", "key": "00" * 16, "plaintext": "00" * 16},
    {"name": "TV2_max_max", "key": "ff" * 16, "plaintext": "ff" * 16},
    {"name": "TV3_single_bit_key", "key": "01" + "00" * 15, "plaintext": "00" * 16},
    {"name": "TV4_incrementing",
     "key": "0123456789abcdef0123456789abcdef",
     "plaintext": "00112233445566778899aabbccddeeff"},
    {"name": "TV5_random",
     "key": "deadbeefcafebabe1234567890abcdef",
     "plaintext": "fedcba9876543210fedcba9876543210"},
]


def main():
    results = []
    for v in VECTORS:
        key = bytes.fromhex(v["key"])
        pt = bytes.fromhex(v["plaintext"])
        ct = encrypt_block(key, pt)
        entry = {
            "name": v["name"],
            "key_hex": v["key"],
            "plaintext_hex": v["plaintext"],
            "ciphertext_hex": ct.hex(),
            "key_bits": 128,
        }
        results.append(entry)
        print(f"{v['name']}:")
        print(f"  Key: {v['key']}")
        print(f"  PT:  {v['plaintext']}")
        print(f"  CT:  {ct.hex()}")
        print()

    output_path = os.path.join(
        os.path.dirname(__file__), "..", "..", "spec", "test-vectors.json"
    )
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"Written to: {output_path}")


if __name__ == "__main__":
    main()
