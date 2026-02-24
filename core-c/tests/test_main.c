#include <stdio.h>
#include "test_framework.h"

/* Declare test functions */
extern void test_vectors(void);
extern void test_roundtrip(void);
extern void test_avalanche(void);
extern void test_modes(void);

int main(void) {
    printf("============================================================\n");
    printf("  NovoCipher C Test Suite\n");
    printf("============================================================\n\n");

    test_vectors();
    printf("\n");
    test_roundtrip();
    printf("\n");
    test_avalanche();
    printf("\n");
    test_modes();

    TEST_SUMMARY();
    TEST_RETURN();
}
