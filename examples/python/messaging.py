#!/usr/bin/env python3
"""Example: simple encrypted messaging between Alice and Bob."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from novocipher import ctr_encrypt_expanded, ctr_decrypt_expanded, expand_key


def main():
    print("NovoCipher Encrypted Messaging Example")
    print("=" * 45)

    # Shared secret key (in practice, use key exchange!)
    shared_key = os.urandom(16)
    ek = expand_key(shared_key)
    print(f"  Shared key: {shared_key.hex()}\n")

    # Alice sends messages
    messages = [
        "Hello Bob!",
        "How are you?",
        "NovoCipher is working!",
        "Goodbye!",
    ]

    encrypted_messages = []
    for msg in messages:
        ct = ctr_encrypt_expanded(ek, msg.encode("utf-8"))
        encrypted_messages.append(ct)
        print(f"  Alice sends: \"{msg}\"")
        print(f"    Encrypted: {ct[:24].hex()}...")

    print()

    # Bob receives and decrypts
    for ct in encrypted_messages:
        pt = ctr_decrypt_expanded(ek, ct)
        print(f"  Bob receives: \"{pt.decode('utf-8')}\"")

    print("\n  All messages delivered securely!")


if __name__ == "__main__":
    main()
