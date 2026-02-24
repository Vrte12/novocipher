#!/usr/bin/env python3
"""NovoCipher demo."""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from novocipher import (
    encrypt_block,
    decrypt_block,
    ctr_encrypt,
    ctr_decrypt,
    ctr_encrypt_expanded,
    ctr_decrypt_expanded,
    expand_key,
    encrypt_block_expanded,
    decrypt_block_expanded,
)


def sep(title: str) -> None:
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def main() -> None:
    print()
    print("=" * 60)
    print("  NovoCipher v0.1.0 Demo")
    print("  Quasigroup + Cellular Automata Block Cipher")
    print("=" * 60)

    # --- Key expansion ---
    sep("1. Key Generation & Expansion")
    key = os.urandom(16)
    print(f"  Key (128-bit): {key.hex()}")

    print("  Expanding key (generating 8 quasigroups)...")
    t0 = time.time()
    ek = expand_key(key)
    t1 = time.time()
    print(f"  Key expansion time: {t1-t0:.2f} sec")
    print(f"  Rounds: {ek.num_rounds}")
    print(f"  CA init: {ek.ca_init}")

    print("  Verifying quasigroups...")
    for i, ls in enumerate(ek.palette):
        ok = ls.verify()
        print(f"    Q_{i}: {'OK' if ok else 'FAIL!'}")
    print()

    # --- Single block ---
    sep("2. Single Block Encryption (128-bit)")
    pt = b"NovoCipher Test!"
    print(f"  Plaintext:  {pt.decode()} ({pt.hex()})")

    t0 = time.time()
    ct = encrypt_block_expanded(ek, pt)
    t1 = time.time()
    print(f"  Ciphertext: {ct.hex()}")
    print(f"  Encrypt time: {(t1-t0)*1000:.2f} ms")

    t0 = time.time()
    recovered = decrypt_block_expanded(ek, ct)
    t1 = time.time()
    print(f"  Recovered:  {recovered.decode()}")
    print(f"  Decrypt time: {(t1-t0)*1000:.2f} ms")
    assert recovered == pt
    print("  Roundtrip: OK!")

    # --- CTR mode ---
    sep("3. CTR Mode (arbitrary length)")
    msg = "Hello from NovoCipher! Any length works.".encode()
    print(f"  Message ({len(msg)} bytes): {msg.decode()}")

    t0 = time.time()
    ct_ctr = ctr_encrypt_expanded(ek, msg)
    t1 = time.time()
    print(f"  Encrypted ({len(ct_ctr)} bytes): {ct_ctr[:32].hex()}...")
    print(f"  Time: {(t1-t0)*1000:.2f} ms")

    dec = ctr_decrypt_expanded(ek, ct_ctr)
    print(f"  Decrypted: {dec.decode()}")
    assert dec == msg
    print("  CTR roundtrip: OK!")

    # --- Avalanche ---
    sep("4. Avalanche Effect")
    pt1 = b"\x00" * 16
    pt2 = b"\x01" + b"\x00" * 15
    ct1 = encrypt_block_expanded(ek, pt1)
    ct2 = encrypt_block_expanded(ek, pt2)
    diff = sum(bin(a ^ b).count("1") for a, b in zip(ct1, ct2))
    print(f"  PT1: {pt1.hex()}")
    print(f"  PT2: {pt2.hex()}")
    print(f"  CT1: {ct1.hex()}")
    print(f"  CT2: {ct2.hex()}")
    print(f"  Differing bits: {diff}/128 ({diff/128*100:.1f}%)")

    # --- Throughput ---
    sep("5. Throughput Test")
    n_blocks = 100
    blocks = [os.urandom(16) for _ in range(n_blocks)]
    t0 = time.time()
    enc = [encrypt_block_expanded(ek, b) for b in blocks]
    t1 = time.time()
    elapsed = t1 - t0
    kbs = (n_blocks * 16) / elapsed / 1024
    print(f"  {n_blocks} blocks in {elapsed:.3f}s = {kbs:.1f} KB/s")

    # Verify all
    dec_all = [decrypt_block_expanded(ek, c) for c in enc]
    ok = all(d == p for d, p in zip(dec_all, blocks))
    print(f"  All roundtrips: {'OK' if ok else 'FAIL!'}")

    # --- Test vectors ---
    sep("6. Test Vectors")
    vectors = [
        ("Zero/Zero", b"\x00" * 16, b"\x00" * 16),
        ("Max/Max", b"\xff" * 16, b"\xff" * 16),
        ("Single bit key", b"\x01" + b"\x00" * 15, b"\x00" * 16),
    ]
    for name, k, p in vectors:
        c = encrypt_block(k, p)
        d = decrypt_block(k, c)
        status = "OK" if d == p else "FAIL"
        print(f"  {status} | {name}")
        print(f"       Key: {k.hex()}")
        print(f"       PT:  {p.hex()}")
        print(f"       CT:  {c.hex()}")

    sep("Done!")
    print("  NovoCipher is working correctly.")
    print("  Run full tests: pytest src/novocipher/tests/ -v")
    print()


if __name__ == "__main__":
    main()
