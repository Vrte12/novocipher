#include "novocipher/novocipher.h"
#include "gf256.h"
#include <string.h>

/* Inverse MDS matrix (precomputed at init time) */
static uint8_t INV_MDS[4][4];
static int inv_mds_ready = 0;

static const uint8_t MDS[4][4] = {
    {2, 3, 1, 7},
    {7, 2, 3, 1},
    {1, 7, 2, 3},
    {3, 1, 7, 2}
};

extern void nc_ca_step(uint8_t state[NC_CA_CELLS], uint8_t rc);

static void compute_inv_mds(void) {
    /* Gauss-Jordan elimination in GF(2^8) */
    uint8_t aug[4][8];
    int i, j, col, row, pivot;

    for (i = 0; i < 4; i++) {
        for (j = 0; j < 4; j++)
            aug[i][j] = MDS[i][j];
        for (j = 0; j < 4; j++)
            aug[i][4 + j] = (i == j) ? 1 : 0;
    }

    for (col = 0; col < 4; col++) {
        pivot = -1;
        for (row = col; row < 4; row++)
            if (aug[row][col] != 0) { pivot = row; break; }

        if (pivot != col) {
            uint8_t tmp[8];
            memcpy(tmp, aug[col], 8);
            memcpy(aug[col], aug[pivot], 8);
            memcpy(aug[pivot], tmp, 8);
        }

        {
            uint8_t inv = nc_gf_inv(aug[col][col]);
            for (j = 0; j < 8; j++)
                aug[col][j] = nc_gf_mul(aug[col][j], inv);
        }

        for (row = 0; row < 4; row++) {
            if (row == col) continue;
            {
                uint8_t factor = aug[row][col];
                if (factor == 0) continue;
                for (j = 0; j < 8; j++)
                    aug[row][j] ^= nc_gf_mul(factor, aug[col][j]);
            }
        }
    }

    for (i = 0; i < 4; i++)
        for (j = 0; j < 4; j++)
            INV_MDS[i][j] = aug[i][4 + j];

    inv_mds_ready = 1;
}

static void qsub_inv(uint8_t state[16],
                     const uint8_t qg_div[][256][256],
                     const uint8_t ca_state[16],
                     uint8_t rc) {
    int i;
    /* Process from last to first */
    for (i = 15; i >= 1; i--) {
        uint8_t qg = ca_state[i];
        state[i] = qg_div[qg][state[i - 1]][state[i]];
    }
    {
        uint8_t qg = ca_state[0];
        state[0] = qg_div[qg][rc][state[0]];
    }
}

static void inv_shift_rows(uint8_t s[16]) {
    uint8_t tmp;
    /* Row 1: right by 1 */
    tmp = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = tmp;
    /* Row 2: right by 2 */
    tmp = s[2]; s[2] = s[10]; s[10] = tmp;
    tmp = s[6]; s[6] = s[14]; s[14] = tmp;
    /* Row 3: right by 3 (= left by 1) */
    tmp = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = tmp;
}

static void inv_mix_columns(uint8_t s[16]) {
    int col, row;
    if (!inv_mds_ready) compute_inv_mds();

    for (col = 0; col < 4; col++) {
        int base = 4 * col;
        uint8_t a[4];
        a[0] = s[base]; a[1] = s[base+1];
        a[2] = s[base+2]; a[3] = s[base+3];
        for (row = 0; row < 4; row++) {
            s[base + row] = nc_gf_mul(INV_MDS[row][0], a[0])
                          ^ nc_gf_mul(INV_MDS[row][1], a[1])
                          ^ nc_gf_mul(INV_MDS[row][2], a[2])
                          ^ nc_gf_mul(INV_MDS[row][3], a[3]);
        }
    }
}

static void key_add(uint8_t state[16], const uint8_t rk[16]) {
    int i;
    for (i = 0; i < 16; i++)
        state[i] ^= rk[i];
}

int nc_decrypt_block(const nc_expanded_key_t *ek,
                     const uint8_t ciphertext[NC_BLOCK_SIZE],
                     uint8_t plaintext[NC_BLOCK_SIZE]) {
    uint8_t state[16];
    uint8_t ca_states[NC_MAX_ROUNDS][NC_CA_CELLS];
    uint8_t ca[16];
    int t, r, n_ca;

    if (!ek || !ciphertext || !plaintext) return NC_ERR_NULL_PTR;
    if (!inv_mds_ready) compute_inv_mds();

    r = ek->num_rounds;

    /* Precompute CA states */
    memcpy(ca, ek->ca_init, 16);
    memcpy(ca_states[0], ca, 16);
    for (t = 0; t < r - 1; t++) {
        nc_ca_step(ca, ek->round_keys[t][0] & 0x07);
        memcpy(ca_states[t + 1], ca, 16);
    }

    memcpy(state, ciphertext, 16);

    /* Undo post-whitening */
    key_add(state, ek->round_keys[r]);

    /* Undo final round */
    key_add(state, ek->round_keys[r - 1]);
    qsub_inv(state, ek->qg_div, ca_states[r - 1], ek->round_constants[r - 1]);

    /* Undo rounds R-2 down to 0 */
    for (t = r - 2; t >= 0; t--) {
        key_add(state, ek->round_keys[t]);
        inv_mix_columns(state);
        inv_shift_rows(state);
        qsub_inv(state, ek->qg_div, ca_states[t], ek->round_constants[t]);
    }

    memcpy(plaintext, state, 16);
    memset(state, 0, 16);

    return NC_OK;
}
