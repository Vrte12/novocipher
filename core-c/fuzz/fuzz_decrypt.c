/*
 * Fuzz target: decrypt arbitrary ciphertext.
 * Tests that decrypt never crashes on arbitrary input.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct NovoCipherKey NovoCipherKey;
extern NovoCipherKey* novocipher_expand_key(const uint8_t key[16]);
extern void novocipher_decrypt_block(const NovoCipherKey* ek,
                                      const uint8_t in[16], uint8_t out[16]);
extern void novocipher_free_key(NovoCipherKey* ek);

int main(int argc, char **argv) {
    uint8_t buf[32];
    size_t n = fread(buf, 1, sizeof(buf), stdin);
    if (n < 32) return 0;

    uint8_t key[16], ct[16], pt[16];
    memcpy(key, buf, 16);
    memcpy(ct, buf + 16, 16);

    NovoCipherKey *ek = novocipher_expand_key(key);
    if (!ek) return 1;

    /* Should never crash regardless of input */
    novocipher_decrypt_block(ek, ct, pt);

    novocipher_free_key(ek);
    return 0;
}
