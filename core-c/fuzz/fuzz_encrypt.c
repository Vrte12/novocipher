/*
 * Fuzz target: encrypt arbitrary data.
 * Build with AFL++: afl-gcc -I../include fuzz_encrypt.c -L../build -lnovocipher
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* Forward declarations (from novocipher.h) */
typedef struct NovoCipherKey NovoCipherKey;
extern NovoCipherKey* novocipher_expand_key(const uint8_t key[16]);
extern void novocipher_encrypt_block(const NovoCipherKey* ek,
                                      const uint8_t in[16], uint8_t out[16]);
extern void novocipher_decrypt_block(const NovoCipherKey* ek,
                                      const uint8_t in[16], uint8_t out[16]);
extern void novocipher_free_key(NovoCipherKey* ek);

int main(int argc, char **argv) {
    uint8_t buf[32];
    size_t n;

    /* Read from stdin (AFL provides input via stdin) */
    n = fread(buf, 1, sizeof(buf), stdin);
    if (n < 32) return 0;  /* Need at least key(16) + plaintext(16) */

    uint8_t key[16], pt[16], ct[16], dec[16];
    memcpy(key, buf, 16);
    memcpy(pt, buf + 16, 16);

    NovoCipherKey *ek = novocipher_expand_key(key);
    if (!ek) return 1;

    novocipher_encrypt_block(ek, pt, ct);
    novocipher_decrypt_block(ek, ct, dec);

    /* Roundtrip must always hold */
    if (memcmp(pt, dec, 16) != 0) {
        fprintf(stderr, "ROUNDTRIP FAILED!\n");
        abort();  /* This will be caught by AFL as a crash */
    }

    novocipher_free_key(ek);
    return 0;
}
