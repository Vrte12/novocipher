#include "gf256.h"

/* Irreducible polynomial: x^8 + x^4 + x^3 + x + 1 = 0x11B */
#define GF_POLY 0x1B  /* Low byte of 0x11B */

uint8_t nc_gf_table[256][256];

static uint8_t gf_mul_slow(uint8_t a, uint8_t b) {
    uint8_t result = 0;
    int i;
    for (i = 0; i < 8; i++) {
        if (b & 1)
            result ^= a;
        {
            uint8_t carry = a & 0x80;
            a <<= 1;
            if (carry)
                a ^= GF_POLY;
        }
        b >>= 1;
    }
    return result;
}

void nc_gf256_init(void) {
    int a, b;
    for (a = 0; a < 256; a++)
        for (b = 0; b < 256; b++)
            nc_gf_table[a][b] = gf_mul_slow((uint8_t)a, (uint8_t)b);
}

uint8_t nc_gf_mul(uint8_t a, uint8_t b) {
    return nc_gf_table[a][b];
}

uint8_t nc_gf_inv(uint8_t a) {
    uint8_t result = 1;
    uint8_t base = a;
    int exp = 254;
    if (a == 0) return 0;
    while (exp > 0) {
        if (exp & 1)
            result = nc_gf_mul(result, base);
        base = nc_gf_mul(base, base);
        exp >>= 1;
    }
    return result;
}
