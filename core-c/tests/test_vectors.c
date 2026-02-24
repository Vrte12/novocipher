#include <string.h>
#include "novocipher/novocipher.h"
#include "test_framework.h"

void test_vectors(void) {
    nc_expanded_key_t ek;
    uint8_t key[16], pt[16], ct[16], dec[16];

    printf("[Test Vectors]\n");

    /* TV1: Zero/Zero roundtrip */
    memset(key, 0, 16);
    memset(pt, 0, 16);
    nc_expand_key(key, 16, &ek);
    nc_encrypt_block(&ek, pt, ct);
    TEST_ASSERT_MEM_NEQ(ct, pt, 16, "TV1: ciphertext != plaintext");
    nc_decrypt_block(&ek, ct, dec);
    TEST_ASSERT_MEM_EQ(dec, pt, 16, "TV1: decrypt(encrypt(pt)) == pt");
    nc_expanded_key_destroy(&ek);

    /* TV2: Max/Max */
    memset(key, 0xFF, 16);
    memset(pt, 0xFF, 16);
    nc_expand_key(key, 16, &ek);
    nc_encrypt_block(&ek, pt, ct);
    TEST_ASSERT_MEM_NEQ(ct, pt, 16, "TV2: ciphertext != plaintext");
    nc_decrypt_block(&ek, ct, dec);
    TEST_ASSERT_MEM_EQ(dec, pt, 16, "TV2: decrypt(encrypt(pt)) == pt");
    nc_expanded_key_destroy(&ek);

    /* TV3: Single bit key */
    memset(key, 0, 16);
    key[0] = 1;
    memset(pt, 0, 16);
    nc_expand_key(key, 16, &ek);
    nc_encrypt_block(&ek, pt, ct);
    nc_decrypt_block(&ek, ct, dec);
    TEST_ASSERT_MEM_EQ(dec, pt, 16, "TV3: single-bit key roundtrip");
    nc_expanded_key_destroy(&ek);
}
