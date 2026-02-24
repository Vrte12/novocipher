#!/usr/bin/env python3
"""Example: streaming encryption of data chunks."""
import os
import sys
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from novocipher import expand_key
from novocipher.encrypt import encrypt_block_expanded


def ctr_stream_encrypt(ek, nonce: bytes, data_chunks):
    """Generator: yields encrypted chunks."""
    counter = 0
    for chunk in data_chunks:
        result = bytearray()
        for i in range(0, len(chunk), 16):
            counter_block = nonce + struct.pack(">I", counter)
            keystream = encrypt_block_expanded(ek, counter_block)
            piece = chunk[i:i + 16]
            for j in range(len(piece)):
                result.append(piece[j] ^ keystream[j])
            counter += 1
        yield bytes(result)


def main():
    print("NovoCipher Streaming Encryption Example")
    print("=" * 45)

    key = os.urandom(16)
    ek = expand_key(key)
    nonce = os.urandom(12)

    # Simulate streaming data
    chunks = [os.urandom(64) for _ in range(5)]
    print(f"  {len(chunks)} chunks of 64 bytes each")

    encrypted_chunks = list(ctr_stream_encrypt(ek, nonce, chunks))

    # Decrypt (same operation in CTR mode)
    decrypted_chunks = list(ctr_stream_encrypt(ek, nonce, encrypted_chunks))

    for i, (orig, dec) in enumerate(zip(chunks, decrypted_chunks)):
        assert orig == dec, f"Chunk {i} mismatch!"
        print(f"  Chunk {i}: OK")

    print("\n  All chunks decrypted correctly!")


if __name__ == "__main__":
    main()
