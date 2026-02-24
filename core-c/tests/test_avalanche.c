#include <string.h>
#include <stdio.h>
#include "novocipher/novocipher.h"
#include "test_framework.h"

static int popcount_byte(uint8_t b) {
    int c = 0;
    while (b) { c += b & 1; b >>= 1; }
    return c;
}

static int hamming_distance(const uint8_t *a, const uint8_t *b, int len) {
    int dist = 0, i;
    for (i = 0; i < len; i++)
        dist += popcount_byte(a[i] ^ b[i]);
    return dist;
}

void test_avalanche(void) {
    nc_expanded_key_t ek;
    uint8_t key[16], pt1[16], pt2[16], ct1[16], ct2[16];
    int bit, dist, total_dist, count;
    double avg;
    char msg[128];

    printf("[Avalanche Tests]\n");

    memset(key, 0x42, 16);
    nc_expand_key(key, 16, &ek);

    total_dist = 0;
    count = 0;

    for (bit = 0; bit < 128; bit += 8) {
        memset(pt1, 0, 16);
        memcpy(pt2, pt1, 16);
        pt2[bit / 8] ^= (1 << (bit % 8));

        nc_encrypt_block(&ek, pt1, ct1);
        nc_encrypt_block(&ek, pt2, ct2);

        dist = hamming_distance(ct1, ct2, 16);
        total_dist += dist;
        count++;
    }

    avg = (double)total_dist / count / 128.0;
    sprintf(msg, "Average avalanche: %.4f (expected ~0.50)", avg);
    TEST_ASSERT(avg >= 0.40 && avg <= 0.60, msg);

    nc_expanded_key_destroy(&ek);
}
