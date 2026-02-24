"""
Compare NovoCipher throughput with AES (via PyCryptodome).

Requires: pip install pycryptodome
Run: python benchmarks/bench_compare.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def bench_novocipher(n_blocks: int) -> float:
    from novocipher import expand_key, encrypt_block_expanded
    key = os.urandom(16)
    ek = expand_key(key)
    blocks = [os.urandom(16) for _ in range(n_blocks)]

    t0 = time.perf_counter()
    for b in blocks:
        encrypt_block_expanded(ek, b)
    return time.perf_counter() - t0


def bench_aes(n_blocks: int) -> float:
    try:
        from Crypto.Cipher import AES
    except ImportError:
        print("  PyCryptodome not installed. Skipping AES comparison.")
        print("  Install with: pip install pycryptodome")
        return -1

    key = os.urandom(16)
    cipher = AES.new(key, AES.MODE_ECB)
    blocks = [os.urandom(16) for _ in range(n_blocks)]

    t0 = time.perf_counter()
    for b in blocks:
        cipher.encrypt(b)
    return time.perf_counter() - t0


if __name__ == "__main__":
    n = 500
    print(f"Comparing {n} blocks:\n")

    t_novo = bench_novocipher(n)
    kbs_novo = (n * 16) / t_novo / 1024
    print(f"  NovoCipher: {t_novo:.3f}s ({kbs_novo:.1f} KB/s)")

    t_aes = bench_aes(n)
    if t_aes > 0:
        kbs_aes = (n * 16) / t_aes / 1024
        print(f"  AES-128:    {t_aes:.3f}s ({kbs_aes:.1f} KB/s)")
        print(f"  Ratio:      AES is {t_novo/t_aes:.0f}x faster")
    print()
