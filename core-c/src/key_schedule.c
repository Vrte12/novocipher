#include "novocipher/novocipher.h"
#include "novocipher/types.h"
#include "sha256.h"
#include "gf256.h"
#include <string.h>

/* Defined in core.c */
extern void nc_prng_init(nc_prng_t *prng, const uint8_t *seed, size_t seed_len);
extern void nc_generate_latin_square(nc_prng_t *prng,
    uint8_t table[NC_QG_ORDER][NC_QG_ORDER]);
extern void nc_build_div_table(
    const uint8_t mul[NC_QG_ORDER][NC_QG_ORDER],
    uint8_t div[NC_QG_ORDER][NC_QG_ORDER]);

static int gf_tables_initialized = 0;

int nc_expand_key(const uint8_t *key, size_t key_len,
                  nc_expanded_key_t *ek) {
    int i, t;
    uint8_t seed_input[64];
    uint8_t seed_hash[32];
    nc_prng_t prng;

    if (!key || !ek) return NC_ERR_NULL_PTR;
    if (key_len != NC_KEY_SIZE_128 && key_len != NC_KEY_SIZE_256)
        return NC_ERR_KEY_LEN;

    /* Initialize GF tables once */
    if (!gf_tables_initialized) {
        nc_gf256_init();
        gf_tables_initialized = 1;
    }

    ek->num_rounds = (key_len == NC_KEY_SIZE_128) ? NC_ROUNDS_128 : NC_ROUNDS_256;

    /* 1. Generate palette of quasigroups */
    for (i = 0; i < NC_PALETTE_SIZE; i++) {
        size_t slen = key_len + 14 + 1; /* key + "NOVOCIPHER_QG_" + i */
        memset(seed_input, 0, sizeof(seed_input));
        memcpy(seed_input, key, key_len);
        memcpy(seed_input + key_len, "NOVOCIPHER_QG_", 14);
        seed_input[key_len + 14] = (uint8_t)i;

        nc_sha256(seed_input, slen, seed_hash);
        nc_prng_init(&prng, seed_hash, 32);

        nc_generate_latin_square(&prng, ek->qg_mul[i]);
        nc_build_div_table(ek->qg_mul[i], ek->qg_div[i]);
    }

    /* 2. Generate CA initial state */
    {
        size_t slen = key_len + 18; /* key + "NOVOCIPHER_CA_INIT" */
        memset(seed_input, 0, sizeof(seed_input));
        memcpy(seed_input, key, key_len);
        memcpy(seed_input + key_len, "NOVOCIPHER_CA_INIT", 18);

        nc_sha256(seed_input, slen, seed_hash);
        for (i = 0; i < NC_CA_CELLS; i++)
            ek->ca_init[i] = seed_hash[i] % NC_CA_STATES;
    }

    /* 3. Generate round keys and constants */
    for (t = 0; t <= ek->num_rounds; t++) {
        size_t slen = key_len + 14 + 4; /* key + "NOVOCIPHER_RK_" + 4-byte t */
        memset(seed_input, 0, sizeof(seed_input));
        memcpy(seed_input, key, key_len);
        memcpy(seed_input + key_len, "NOVOCIPHER_RK_", 14);
        seed_input[key_len + 14] = (uint8_t)(t >> 24);
        seed_input[key_len + 15] = (uint8_t)(t >> 16);
        seed_input[key_len + 16] = (uint8_t)(t >> 8);
        seed_input[key_len + 17] = (uint8_t)t;

        nc_sha256(seed_input, slen, seed_hash);
        memcpy(ek->round_keys[t], seed_hash, NC_BLOCK_SIZE);
        ek->round_constants[t] = seed_hash[NC_BLOCK_SIZE];
    }

    /* Clean up */
    memset(&prng, 0, sizeof(prng));
    memset(seed_input, 0, sizeof(seed_input));
    memset(seed_hash, 0, sizeof(seed_hash));

    return NC_OK;
}
