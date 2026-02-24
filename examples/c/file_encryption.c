/*
 * NovoCipher C Example: encrypt/decrypt a message.
 * Build: cl /I..\..\core-c\include example.c /link ..\..\core-c\build\novocipher.lib
 */
#include <stdio.h>
#include <string.h>
#include "novocipher/novocipher.h"

int main(void) {
    printf("NovoCipher C Example\n");
    printf("====================\n\n");

    /* Key and plaintext */
    uint8_t key[16] = {0};  /* zero key for demo */
    uint8_t pt[16] = "Hello NovoCipher";
    uint8_t ct[16], dec[16];

    printf("  Key: ");
    for (int i = 0; i < 16; i++) printf("%02x", key[i]);
    printf("\n");

    printf("  PT:  ");
    for (int i = 0; i < 16; i++) printf("%02x", pt[i]);
    printf("  (\"%.16s\")\n", pt);

    /* Expand key */
    NovoCipherKey *ek = novocipher_expand_key(key);
    if (!ek) {
        fprintf(stderr, "Key expansion failed!\n");
        return 1;
    }

    /* Encrypt */
    novocipher_encrypt_block(ek, pt, ct);
    printf("  CT:  ");
    for (int i = 0; i < 16; i++) printf("%02x", ct[i]);
    printf("\n");

    /* Decrypt */
    novocipher_decrypt_block(ek, ct, dec);
    printf("  Dec: ");
    for (int i = 0; i < 16; i++) printf("%02x", dec[i]);
    printf("  (\"%.16s\")\n", dec);

    /* Verify */
    if (memcmp(pt, dec, 16) == 0) {
        printf("\n  Roundtrip: OK!\n");
    } else {
        printf("\n  Roundtrip: FAIL!\n");
    }

    novocipher_free_key(ek);
    return 0;
}
