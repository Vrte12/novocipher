/**
 * Minimal SHA-256 implementation for key schedule.
 * NOT a general-purpose crypto library — just what NovoCipher needs.
 */

#ifndef NC_SHA256_H
#define NC_SHA256_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buffer[64];
} nc_sha256_ctx;

void nc_sha256_init(nc_sha256_ctx *ctx);
void nc_sha256_update(nc_sha256_ctx *ctx, const uint8_t *data, size_t len);
void nc_sha256_final(nc_sha256_ctx *ctx, uint8_t hash[32]);

/* Convenience: hash in one call */
void nc_sha256(const uint8_t *data, size_t len, uint8_t hash[32]);

#endif
