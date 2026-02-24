#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "novocipher/novocipher.h"
#include "test_framework.h"

/* Simple LCG for test randomness (not crypto!) */
static uint32_t test_rand_state = 12345;
static uint8_t test_rand_byte(void) {
    test_rand_state = test_rand_state * 1103515245 + 12345;
    return (uint8_t)((test_rand_state >> 16) & 0xFF);
}
static void test_rand_fill(uint8_t *buf, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) buf[i] = test_rand_byte();
}

void test_roundtrip(void) {
    nc_expanded_key_t ek;
    uint8_t key[16], pt[16], ct[16], dec[16];
    int i, all_ok;
    char msg[64];

    printf("[Roundtrip Tests]\n");

    /* 20 random roundtrips */
    all_ok = 1;
    test_rand_state = (uint32_t)time(NULL);

    for (i = 0; i < 20; i++) {
        test_rand_fill(key, 16);
        test_rand_fill(pt, 16);

        nc_expand_key(key, 16, &ek);
        nc_encrypt_block(&ek, pt, ct);
        nc_decrypt_block(&ek, ct, dec);

        if (memcmp(dec, pt, 16) != 0) {
            all_ok = 0;
            sprintf(msg, "Roundtrip %d FAILED", i);
            TEST_ASSERT(0, msg);
            break;
        }
        nc_expanded_key_destroy(&ek);
    }
    if (all_ok) {
        TEST_ASSERT(1, "20 random roundtrips passed");
    }

    /* 256-bit key */
    {
        uint8_t key256[32];
        test_rand_fill(key256, 32);
        test_rand_fill(pt, 16);
        nc_expand_key(key256, 32, &ek);
        nc_encrypt_block(&ek, pt, ct);
        nc_decrypt_block(&ek, ct, dec);
        TEST_ASSERT_MEM_EQ(dec, pt, 16, "256-bit key roundtrip");
        nc_expanded_key_destroy(&ek);
    }

    /* Deterministic */
    {
        uint8_t ct2[16];
        test_rand_fill(key, 16);
        test_rand_fill(pt, 16);
        nc_expand_key(key, 16, &ek);
        nc_encrypt_block(&ek, pt, ct);
        nc_encrypt_block(&ek, pt, ct2);
        TEST_ASSERT_MEM_EQ(ct, ct2, 16, "Deterministic encryption");
        nc_expanded_key_destroy(&ek);
    }

    /* Different plaintexts -> different ciphertexts */
    {
        uint8_t pt2[16], ct2[16];
        test_rand_fill(key, 16);
        memset(pt, 0, 16);
        memset(pt2, 0, 16);
        pt2[0] = 1;
        nc_expand_key(key, 16, &ek);
        nc_encrypt_block(&ek, pt, ct);
        nc_encrypt_block(&ek, pt2, ct2);
        TEST_ASSERT_MEM_NEQ(ct, ct2, 16, "Different PT -> different CT");
        nc_expanded_key_destroy(&ek);
    }
}
