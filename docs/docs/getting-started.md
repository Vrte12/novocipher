# Getting Started

## Python Quick Start

```python
from novocipher import encrypt_block, decrypt_block, expand_key
from novocipher import encrypt_block_expanded, decrypt_block_expanded

# Generate or define a 128-bit key
key = bytes.fromhex("0123456789abcdef0123456789abcdef")

# Expand key once (expensive, ~3-40 seconds in Python)
ek = expand_key(key)

# Encrypt a block
plaintext = b"NovoCipher Test!"  # exactly 16 bytes
ciphertext = encrypt_block_expanded(ek, plaintext)

# Decrypt
recovered = decrypt_block_expanded(ek, ciphertext)
assert recovered == plaintext
```

## CTR Mode (any length)

```python
from novocipher import ctr_encrypt, ctr_decrypt

key = bytes(16)  # your key
message = b"Hello, NovoCipher! Any length works."

encrypted = ctr_encrypt(key, message)  # prepends random nonce
decrypted = ctr_decrypt(key, encrypted)
assert decrypted == message
```
