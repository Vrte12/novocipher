#include <string.h>
#include <stdlib.h>
#include "novocipher/novocipher.h"
#include "test_framework.h"

void test_modes(void) {
    nc_expanded_key_t ek;
    uint8_t key[16];
    uint8_t nonce[12] = {1,2,3,4,5,6,7,8,9,10,11,12};

    printf("[Mode Tests]\n");

    memset(key, 0x55, 16);
    nc_expand_key(key, 16, &ek);

    /* CTR: various lengths */
    {
        size_t lengths[] = {1, 15, 16, 17, 31, 32, 100, 0};
        int li;
        for (li = 0; lengths[li] > 0; li++) {
            size_t len = lengths[li];
            uint8_t *plain = (uint8_t *)calloc(len, 1);
            uint8_t *enc = (uint8_t *)malloc(len);
            uint8_t *dec = (uint8_t *)malloc(len);
            size_t i;
            char msg[64];

            for (i = 0; i < len; i++) plain[i] = (uint8_t)(i & 0xFF);

            nc_ctr_process(&ek, nonce, plain, enc, len);
            nc_ctr_process(&ek, nonce, enc, dec, len);

            sprintf(msg, "CTR roundtrip len=%d", (int)len);
            TEST_ASSERT(memcmp(plain, dec, len) == 0, msg);

            free(plain); free(enc); free(dec);
        }
    }

    /* CTR: empty data */
    {
        int rc = nc_ctr_process(&ek, nonce, NULL, NULL, 0);
        TEST_ASSERT(rc == NC_OK, "CTR empty data");
    }

    nc_expanded_key_destroy(&ek);
}
