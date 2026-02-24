"""
Basic timing analysis for NovoCipher.

Checks whether encryption time varies with input data
(potential timing side-channel).

NOTE: Python is not suitable for precise timing analysis.
Use C/Rust implementation with dudect for real testing.
"""

import os
import sys
import time
import statistics

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "reference", "src"))

from novocipher import expand_key, encrypt_block_expanded


def main():
    key = os.urandom(16)
    ek = expand_key(key)
    n_samples = 1000

    # Group A: encrypt zero blocks
    times_zero = []
    for _ in range(n_samples):
        pt = b"\x00" * 16
        t0 = time.perf_counter_ns()
        encrypt_block_expanded(ek, pt)
        t1 = time.perf_counter_ns()
        times_zero.append(t1 - t0)

    # Group B: encrypt random blocks
    times_random = []
    for _ in range(n_samples):
        pt = os.urandom(16)
        t0 = time.perf_counter_ns()
        encrypt_block_expanded(ek, pt)
        t1 = time.perf_counter_ns()
        times_random.append(t1 - t0)

    mean_zero = statistics.mean(times_zero)
    mean_random = statistics.mean(times_random)
    std_zero = statistics.stdev(times_zero)
    std_random = statistics.stdev(times_random)

    # Welch's t-test
    t_stat = abs(mean_zero - mean_random) / (
        (std_zero**2/n_samples + std_random**2/n_samples) ** 0.5
    )

    print(f"Timing Analysis ({n_samples} samples per group)")
    print(f"  Zero blocks:   mean={mean_zero:.0f}ns, std={std_zero:.0f}ns")
    print(f"  Random blocks: mean={mean_random:.0f}ns, std={std_random:.0f}ns")
    print(f"  Difference:    {abs(mean_zero-mean_random):.0f}ns")
    print(f"  Welch's t:     {t_stat:.2f}")
    print(f"  Result:        {'PASS (no timing leak detected)' if t_stat < 4.5 else 'WARNING: possible timing leak'}")
    print()
    print("NOTE: Python timing is noisy. Use C/Rust + dudect for real analysis.")


if __name__ == "__main__":
    main()
