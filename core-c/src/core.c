#include "novocipher/novocipher.h"
#include "novocipher/types.h"
#include "sha256.h"
#include "gf256.h"
#include <string.h>

/* ============ PRNG ============ */

void nc_prng_init(nc_prng_t *prng, const uint8_t *seed, size_t seed_len) {
    nc_sha256(seed, seed_len, prng->seed);
    prng->counter = 0;
    prng->pos = 32; /* Force refill on first use */
    memset(prng->buffer, 0, 32);
}

static void nc_prng_refill(nc_prng_t *prng) {
    uint8_t input[40]; /* 32 seed + 8 counter */
    memcpy(input, prng->seed, 32);
    /* Little-endian counter */
    input[32] = (uint8_t)(prng->counter);
    input[33] = (uint8_t)(prng->counter >> 8);
    input[34] = (uint8_t)(prng->counter >> 16);
    input[35] = (uint8_t)(prng->counter >> 24);
    input[36] = (uint8_t)(prng->counter >> 32);
    input[37] = (uint8_t)(prng->counter >> 40);
    input[38] = (uint8_t)(prng->counter >> 48);
    input[39] = (uint8_t)(prng->counter >> 56);
    nc_sha256(input, 40, prng->buffer);
    prng->counter++;
    prng->pos = 0;
}

uint8_t nc_prng_next_byte(nc_prng_t *prng) {
    if (prng->pos >= 32)
        nc_prng_refill(prng);
    return prng->buffer[prng->pos++];
}

/* Uniform random int in [0, upper) with rejection sampling */
int nc_prng_next_int(nc_prng_t *prng, int upper) {
    int bits_needed, byte_count, mask, val, i;
    if (upper <= 1) return 0;

    bits_needed = 0;
    { int tmp = upper - 1; while (tmp > 0) { bits_needed++; tmp >>= 1; } }
    byte_count = (bits_needed + 7) / 8;
    mask = (1 << bits_needed) - 1;

    for (;;) {
        val = 0;
        for (i = 0; i < byte_count; i++)
            val = (val << 8) | nc_prng_next_byte(prng);
        val &= mask;
        if (val < upper)
            return val;
    }
}

/* ============ Latin Square Generation ============ */

void nc_generate_latin_square(
    nc_prng_t *prng,
    uint8_t table[NC_QG_ORDER][NC_QG_ORDER]
) {
    int a, b, step, op, r1, r2, c1, c2, s1, s2, i;
    uint8_t tmp;

    /* Initialize cyclic: T[a][b] = (a + b) mod 256 */
    for (a = 0; a < NC_QG_ORDER; a++)
        for (b = 0; b < NC_QG_ORDER; b++)
            table[a][b] = (uint8_t)((a + b) % NC_QG_ORDER);

    /* Shuffle */
    for (step = 0; step < NC_SHUFFLE_STEPS; step++) {
        op = nc_prng_next_int(prng, 3);

        if (op == 0) {
            /* Swap two rows */
            r1 = nc_prng_next_int(prng, NC_QG_ORDER);
            r2 = nc_prng_next_int(prng, NC_QG_ORDER);
            if (r1 != r2) {
                for (i = 0; i < NC_QG_ORDER; i++) {
                    tmp = table[r1][i];
                    table[r1][i] = table[r2][i];
                    table[r2][i] = tmp;
                }
            }
        } else if (op == 1) {
            /* Swap two columns */
            c1 = nc_prng_next_int(prng, NC_QG_ORDER);
            c2 = nc_prng_next_int(prng, NC_QG_ORDER);
            if (c1 != c2) {
                for (i = 0; i < NC_QG_ORDER; i++) {
                    tmp = table[i][c1];
                    table[i][c1] = table[i][c2];
                    table[i][c2] = tmp;
                }
            }
        } else {
            /* Relabel two symbols */
            s1 = nc_prng_next_int(prng, NC_QG_ORDER);
            s2 = nc_prng_next_int(prng, NC_QG_ORDER);
            if (s1 != s2) {
                for (a = 0; a < NC_QG_ORDER; a++) {
                    for (b = 0; b < NC_QG_ORDER; b++) {
                        if (table[a][b] == (uint8_t)s1)
                            table[a][b] = (uint8_t)s2;
                        else if (table[a][b] == (uint8_t)s2)
                            table[a][b] = (uint8_t)s1;
                    }
                }
            }
        }
    }
}

/* Build division table from multiplication table */
void nc_build_div_table(
    const uint8_t mul[NC_QG_ORDER][NC_QG_ORDER],
    uint8_t div[NC_QG_ORDER][NC_QG_ORDER]
) {
    int a, c;
    for (a = 0; a < NC_QG_ORDER; a++)
        for (c = 0; c < NC_QG_ORDER; c++)
            div[a][mul[a][c]] = (uint8_t)c;
}

/* ============ Cellular Automaton ============ */

void nc_ca_step(uint8_t state[NC_CA_CELLS], uint8_t rc) {
    uint8_t new_state[NC_CA_CELLS];
    int i;
    for (i = 0; i < NC_CA_CELLS; i++) {
        int left   = state[(i + NC_CA_CELLS - 1) % NC_CA_CELLS];
        int center = state[i];
        int right  = state[(i + 1) % NC_CA_CELLS];
        new_state[i] = (uint8_t)(
            (left * NC_CA_COEFF_L + center * NC_CA_COEFF_C +
             right * NC_CA_COEFF_R + rc) % NC_CA_STATES
        );
    }
    memcpy(state, new_state, NC_CA_CELLS);
}
