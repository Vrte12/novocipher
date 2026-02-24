#include "novocipher/novocipher.h"
#include <string.h>

void nc_expanded_key_destroy(nc_expanded_key_t *ek) {
    if (ek) {
        /* Volatile to prevent compiler optimization */
        volatile uint8_t *p = (volatile uint8_t *)ek;
        size_t i;
        for (i = 0; i < sizeof(nc_expanded_key_t); i++)
            p[i] = 0;
    }
}

const char* nc_version(void) {
    return "0.1.0";
}
