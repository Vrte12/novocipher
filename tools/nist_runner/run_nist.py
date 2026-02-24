"""
Generate cipher output for NIST SP 800-22 statistical testing.

Outputs a binary file of cipher output that can be fed into
NIST statistical test suite or dieharder.

Usage: python run_nist.py [--bytes N] [--output FILE]
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "reference", "src"))


def main():
    n_bytes = 1_000_000  # 1 MB default
    output_file = "novocipher_output.bin"

    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--bytes" and i + 1 < len(args):
            n_bytes = int(args[i + 1])
            i += 2
        elif args[i] == "--output" and i + 1 < len(args):
            output_file = args[i + 1]
            i += 2
        else:
            i += 1

    from novocipher import expand_key, encrypt_block_expanded

    key = bytes.fromhex("0123456789abcdef0123456789abcdef")
    print(f"Generating {n_bytes} bytes of cipher output...")
    print(f"Key: {key.hex()}")

    ek = expand_key(key)
    blocks_needed = (n_bytes + 15) // 16

    with open(output_file, "wb") as f:
        for i in range(blocks_needed):
            pt = i.to_bytes(16, "big")
            ct = encrypt_block_expanded(ek, pt)
            f.write(ct)
            if (i + 1) % 10000 == 0:
                pct = (i + 1) / blocks_needed * 100
                print(f"  {pct:.1f}%...")

    actual_size = os.path.getsize(output_file)
    print(f"Written {actual_size} bytes to {output_file}")
    print("Feed this file to NIST SP 800-22 or dieharder for analysis.")


if __name__ == "__main__":
    main()
