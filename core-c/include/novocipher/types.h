#ifndef NOVOCIPHER_TYPES_H
#define NOVOCIPHER_TYPES_H

#include <stdint.h>
#include <stddef.h>

/* Internal PRNG state for key expansion */
typedef struct nc_prng {
    uint8_t seed[32];
    uint64_t counter;
    uint8_t buffer[32];
    int pos;
} nc_prng_t;

#endif /* NOVOCIPHER_TYPES_H */
