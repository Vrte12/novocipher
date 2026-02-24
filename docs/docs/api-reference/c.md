# C API

See `core-c/include/novocipher/novocipher.h` for full API.

```c
// Key management
NovoCipherKey* novocipher_expand_key(const uint8_t key[16]);
void novocipher_free_key(NovoCipherKey* ek);

// Block operations
void novocipher_encrypt_block(const NovoCipherKey* ek,
                               const uint8_t in[16], uint8_t out[16]);
void novocipher_decrypt_block(const NovoCipherKey* ek,
                               const uint8_t in[16], uint8_t out[16]);
```
