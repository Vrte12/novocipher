#include "novocipher/novocipher.h"
#include <string.h>

int nc_ctr_process(const nc_expanded_key_t *ek,
                   const uint8_t nonce[NC_NONCE_SIZE],
                   const uint8_t *input,
                   uint8_t *output,
                   size_t len) {
    uint8_t counter_block[NC_BLOCK_SIZE];
    uint8_t keystream[NC_BLOCK_SIZE];
    uint32_t counter = 0;
    size_t i, j, chunk_len;
    int rc;

    if (!ek || !nonce || (!input && len > 0) || (!output && len > 0))
        return NC_ERR_NULL_PTR;

    for (i = 0; i < len; i += NC_BLOCK_SIZE) {
        /* Build counter block: nonce(12) || counter(4, big-endian) */
        memcpy(counter_block, nonce, NC_NONCE_SIZE);
        counter_block[12] = (uint8_t)(counter >> 24);
        counter_block[13] = (uint8_t)(counter >> 16);
        counter_block[14] = (uint8_t)(counter >> 8);
        counter_block[15] = (uint8_t)counter;

        rc = nc_encrypt_block(ek, counter_block, keystream);
        if (rc != NC_OK) return rc;

        chunk_len = len - i;
        if (chunk_len > NC_BLOCK_SIZE) chunk_len = NC_BLOCK_SIZE;

        for (j = 0; j < chunk_len; j++)
            output[i + j] = input[i + j] ^ keystream[j];

        counter++;
        if (counter == 0) return NC_ERR_OVERFLOW; /* 32-bit wrap */
    }

    memset(counter_block, 0, NC_BLOCK_SIZE);
    memset(keystream, 0, NC_BLOCK_SIZE);
    return NC_OK;
}
