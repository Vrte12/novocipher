#ifndef NC_GF256_H
#define NC_GF256_H

#include <stdint.h>

/* Initialize GF(2^8) multiplication table. Call once at startup. */
void nc_gf256_init(void);

/* Fast GF(2^8) multiplication via precomputed table */
uint8_t nc_gf_mul(uint8_t a, uint8_t b);

/* GF(2^8) inverse via Fermat's little theorem */
uint8_t nc_gf_inv(uint8_t a);

/* Global multiplication table (read-only after init) */
extern uint8_t nc_gf_table[256][256];

#endif
