#include <stdio.h>
#include <string.h>
#include <time.h>
#include "novocipher/novocipher.h"

int main(void) {
    nc_expanded_key_t ek;
    uint8_t key[16];
    uint8_t block[16];
    clock_t t0, t1;
    double elapsed;
    int n_blocks = 100000;
    int i;

    printf("NovoCipher C Benchmark\n");
    printf("======================\n\n");

    memset(key, 0x42, 16);

    printf("Key expansion...\n");
    t0 = clock();
    nc_expand_key(key, 16, &ek);
    t1 = clock();
    printf("  Time: %.3f sec\n\n", (double)(t1-t0)/CLOCKS_PER_SEC);

    printf("Encrypting %d blocks...\n", n_blocks);
    memset(block, 0xAA, 16);

    t0 = clock();
    for (i = 0; i < n_blocks; i++) {
        nc_encrypt_block(&ek, block, block);
    }
    t1 = clock();

    elapsed = (double)(t1 - t0) / CLOCKS_PER_SEC;
    printf("  Time: %.3f sec\n", elapsed);
    printf("  Throughput: %.1f KB/s\n", (n_blocks * 16.0) / elapsed / 1024.0);
    printf("  %.1f MB/s\n", (n_blocks * 16.0) / elapsed / (1024.0 * 1024.0));
    printf("  %.3f us/block\n", elapsed / n_blocks * 1e6);

    nc_expanded_key_destroy(&ek);
    return 0;
}
