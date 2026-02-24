# Python API

## Core Functions

```python
from novocipher import (
    encrypt_block,           # Single block encrypt
    decrypt_block,           # Single block decrypt
    expand_key,              # Key expansion (slow, do once)
    encrypt_block_expanded,  # Fast encrypt with pre-expanded key
    decrypt_block_expanded,  # Fast decrypt with pre-expanded key
    ctr_encrypt,             # CTR mode encrypt (any length)
    ctr_decrypt,             # CTR mode decrypt
)
```

See `reference/src/novocipher/__init__.py` for full API.
