#!/usr/bin/env python3
"""Example: encrypt/decrypt a file using NovoCipher CTR mode."""
import os
import sys
import time

# Add project root to path
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from novocipher import ctr_encrypt, ctr_decrypt, expand_key
from novocipher import ctr_encrypt_expanded, ctr_decrypt_expanded


def encrypt_file(key: bytes, input_path: str, output_path: str) -> None:
    """Encrypt a file using CTR mode."""
    ek = expand_key(key)
    with open(input_path, "rb") as f:
        plaintext = f.read()

    print(f"  Input:  {input_path} ({len(plaintext)} bytes)")
    t0 = time.time()
    ciphertext = ctr_encrypt_expanded(ek, plaintext)
    elapsed = time.time() - t0

    with open(output_path, "wb") as f:
        f.write(ciphertext)

    print(f"  Output: {output_path} ({len(ciphertext)} bytes)")
    print(f"  Time:   {elapsed:.3f}s")


def decrypt_file(key: bytes, input_path: str, output_path: str) -> None:
    """Decrypt a file using CTR mode."""
    ek = expand_key(key)
    with open(input_path, "rb") as f:
        ciphertext = f.read()

    print(f"  Input:  {input_path} ({len(ciphertext)} bytes)")
    t0 = time.time()
    plaintext = ctr_decrypt_expanded(ek, ciphertext)
    elapsed = time.time() - t0

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"  Output: {output_path} ({len(plaintext)} bytes)")
    print(f"  Time:   {elapsed:.3f}s")


def main():
    print("=" * 50)
    print("  NovoCipher File Encryption Example")
    print("=" * 50)

    # Create a test file
    test_data = b"Hello, NovoCipher!\n" * 100
    with open("test_input.txt", "wb") as f:
        f.write(test_data)

    key = os.urandom(16)
    print(f"\n  Key: {key.hex()}")

    print("\n  --- Encrypting ---")
    encrypt_file(key, "test_input.txt", "test_encrypted.bin")

    print("\n  --- Decrypting ---")
    decrypt_file(key, "test_encrypted.bin", "test_decrypted.txt")

    # Verify
    with open("test_decrypted.txt", "rb") as f:
        recovered = f.read()
    assert recovered == test_data, "MISMATCH!"
    print(f"\n  Verification: OK (files match)")

    # Cleanup
    for f in ["test_input.txt", "test_encrypted.bin", "test_decrypted.txt"]:
        os.remove(f)
    print("  Cleaned up temp files.\n")


if __name__ == "__main__":
    main()
