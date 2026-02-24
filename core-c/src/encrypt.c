#include "novocipher/novocipher.h"
#include "gf256.h"
#include <string.h>

/* MDS matrix */
static const uint8_t MDS[4][4] = {
    {2, 3, 1, 7},
    {7, 2, 3, 1},
    {1, 7, 2, 3},
    {3, 1, 7, 2}
};

extern void nc_ca_step(uint8_t state[NC_CA_CELLS], uint8_t rc);

static void qsub(uint8_t state[16],
                  const uint8_t qg_mul[][256][256],
                  const uint8_t ca_state[16],
                  uint8_t rc) {
    uint8_t prev = rc;
    int i;
    for (i = 0; i < 16; i++) {
        uint8_t qg = ca_state[i];
        state[i] = qg_mul[qg][prev][state[i]];
        prev = state[i];
    }
}

static void shift_rows(uint8_t s[16]) {
    uint8_t tmp;
    /* Row 1: left by 1 */
    tmp = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = tmp;
    /* Row 2: left by 2 */
    tmp = s[2]; s[2] = s[10]; s[10] = tmp;
    tmp = s[6]; s[6] = s[14]; s[14] = tmp;
    /* Row 3: left by 3 (= right by 1) */
    tmp = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = tmp;
}

static void mix_columns(uint8_t s[16]) {
    int col, row;
    for (col = 0; col < 4; col++) {
        int base = 4 * col;
        uint8_t a[4];
        a[0] = s[base]; a[1] = s[base+1];
        a[2] = s[base+2]; a[3] = s[base+3];
        for (row = 0; row < 4; row++) {
            s[base + row] = nc_gf_mul(MDS[row][0], a[0])
                          ^ nc_gf_mul(MDS[row][1], a[1])
                          ^ nc_gf_mul(MDS[row][2], a[2])
                          ^ nc_gf_mul(MDS[row][3], a[3]);
        }
    }
}

static void key_add(uint8_t state[16], const uint8_t rk[16]) {
    int i;
    for (i = 0; i < 16; i++)
        state[i] ^= rk[i];
}

int nc_encrypt_block(const nc_expanded_key_t *ek,
                     const uint8_t plaintext[NC_BLOCK_SIZE],
                     uint8_t ciphertext[NC_BLOCK_SIZE]) {
    uint8_t state[16];
    uint8_t ca[16];
    int t, r;

    if (!ek || !plaintext || !ciphertext) return NC_ERR_NULL_PTR;

    memcpy(state, plaintext, 16);
    memcpy(ca, ek->ca_init, 16);
    r = ek->num_rounds;

    /* Rounds 0 to R-2 */
    for (t = 0; t < r - 1; t++) {
        qsub(state, ek->qg_mul, ca, ek->round_constants[t]);
        shift_rows(state);
        mix_columns(state);
        key_add(state, ek->round_keys[t]);
        nc_ca_step(ca, ek->round_keys[t][0] & 0x07);
    }

    /* Final round (no mix) */
    qsub(state, ek->qg_mul, ca, ek->round_constants[r - 1]);
    key_add(state, ek->round_keys[r - 1]);

    /* Post-whitening */
    key_add(state, ek->round_keys[r]);

    memcpy(ciphertext, state, 16);

    /* Clean sensitive data */
    memset(state, 0, 16);
    memset(ca, 0, 16);

    return NC_OK;
}
