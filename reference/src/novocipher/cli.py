"""
NovoCipher command-line interface.

Usage (requires 'cli' extras: pip install novocipher[cli]):
    novocipher encrypt -k <hex_key> -i input.txt -o output.enc
    novocipher decrypt -k <hex_key> -i output.enc -o recovered.txt
    novocipher benchmark -n 1000
"""

import os
import sys
import time


def app() -> None:
    """Simple CLI without external dependencies."""
    args = sys.argv[1:]

    if not args or args[0] in ("-h", "--help", "help"):
        print("NovoCipher CLI")
        print("  benchmark [--blocks N]  Run encryption benchmark")
        print("  test                    Run basic roundtrip test")
        print("  version                 Show version")
        return

    if args[0] == "version":
        from novocipher import __version__
        print(f"NovoCipher v{__version__}")
        return

    if args[0] == "test":
        from novocipher import encrypt_block, decrypt_block
        key = os.urandom(16)
        pt = os.urandom(16)
        ct = encrypt_block(key, pt)
        recovered = decrypt_block(key, ct)
        if recovered == pt:
            print("OK: Roundtrip test passed!")
        else:
            print("FAIL: Roundtrip test failed!")
            sys.exit(1)
        return

    if args[0] == "benchmark":
        n_blocks = 100
        if len(args) > 1 and args[1] == "--blocks" and len(args) > 2:
            n_blocks = int(args[2])

        from novocipher import expand_key, encrypt_block_expanded
        key = os.urandom(16)
        print(f"Expanding key...")
        t0 = time.time()
        ek = expand_key(key)
        t1 = time.time()
        print(f"  Key expansion: {t1-t0:.2f}s")

        blocks = [os.urandom(16) for _ in range(n_blocks)]
        print(f"Encrypting {n_blocks} blocks...")
        t0 = time.time()
        for b in blocks:
            encrypt_block_expanded(ek, b)
        t1 = time.time()
        elapsed = t1 - t0
        kbs = (n_blocks * 16) / elapsed / 1024
        print(f"  {n_blocks} blocks in {elapsed:.3f}s = {kbs:.1f} KB/s")
        return

    print(f"Unknown command: {args[0]}")
    sys.exit(1)


if __name__ == "__main__":
    app()
