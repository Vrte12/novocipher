/*
 * dudect Device Under Test (DUT) for NovoCipher.
 *
 * This file provides the interface for the dudect framework
 * to test NovoCipher for timing leakage.
 *
 * See: https://github.com/oreparaz/dudect
 *
 * Build: gcc -O2 -I../../../core-c/include dut_novocipher.c \
 *        -L../../../core-c/build -lnovocipher -o dut_novocipher
 */
#include <stdint.h>
#include <string.h>

/* Include NovoCipher header */
/* #include "novocipher/novocipher.h" */

/* dudect interface */
#define DUDECT_IMPLEMENTATION
/* #include "dudect.h" */

/*
 * Placeholder: implement prepare_inputs() and do_one_computation()
 * following the dudect API.
 *
 * prepare_inputs: generate two classes of inputs (fixed vs random)
 * do_one_computation: call novocipher_encrypt_block and measure timing
 */

int main(void) {
    /* TODO: integrate with dudect framework */
    return 0;
}
