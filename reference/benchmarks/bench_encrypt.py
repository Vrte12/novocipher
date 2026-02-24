"""
NovoCipher encryption benchmarks.

Run with: python -m pytest benchmarks/bench_encrypt.py -v
Or directly: python benchmarks/bench_encrypt.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from novocipher import expand_key, encrypt_block_expanded


def benchmark_key_expansion(n_iterations: int = 3) -> None:
    """Benchmark key expansion time."""
    print(f"\n--- Key Expansion ({n_iterations} iterations) ---")
    times = []
    for i in range(n_iterations):
        key = os.urandom(16)
        t0 = time.perf_counter()
        ek = expand_key(key)
        t1 = time.perf_counter()
        times.append(t1 - t0)
        print(f"  Iteration {i+1}: {times[-1]:.3f}s")
    avg = sum(times) / len(times)
    print(f"  Average: {avg:.3f}s")


def benchmark_encryption(n_blocks: int = 500) -> None:
    """Benchmark block encryption throughput."""
    print(f"\n--- Block Encryption ({n_blocks} blocks) ---")
    key = os.urandom(16)
    print("  Expanding key...")
    ek = expand_key(key)
    blocks = [os.urandom(16) for _ in range(n_blocks)]

    t0 = time.perf_counter()
    for b in blocks:
        encrypt_block_expanded(ek, b)
    t1 = time.perf_counter()

    elapsed = t1 - t0
    total_bytes = n_blocks * 16
    kbs = total_bytes / elapsed / 1024
    bps = n_blocks / elapsed
    print(f"  Time: {elapsed:.3f}s")
    print(f"  Throughput: {kbs:.1f} KB/s ({bps:.0f} blocks/s)")
    print(f"  Per block: {elapsed/n_blocks*1000:.3f} ms")


if __name__ == "__main__":
    print("=" * 50)
    print("  NovoCipher Benchmarks (Python reference)")
    print("=" * 50)
    benchmark_key_expansion()
    benchmark_encryption()
    print("\nDone.")
