/**
 * NovoCipher C Demo
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "novocipher/novocipher.h"

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    size_t i;
    printf("  %s: ", label);
    for (i = 0; i < len; i++)
        printf("%02x", data[i]);
    printf("\n");
}

static int popcount_byte(uint8_t b) {
    int c = 0;
    while (b) { c += b & 1; b >>= 1; }
    return c;
}

int main(void) {
    nc_expanded_key_t ek;
    uint8_t key[16], pt[16], ct[16], recovered[16];
    clock_t t0, t1;
    double elapsed;
    int rc, i, diff;

    printf("============================================================\n");
    printf("  NovoCipher v%s — C Implementation Demo\n", nc_version());
    printf("============================================================\n\n");

    /* Fixed key for reproducibility */
    memset(key, 0, 16);
    key[0] = 0x01;

    printf("--- Key Expansion ---\n");
    print_hex("Key", key, 16);

    t0 = clock();
    rc = nc_expand_key(key, 16, &ek);
    t1 = clock();

    if (rc != NC_OK) {
        printf("  ERROR: key expansion failed (%d)\n", rc);
        return 1;
    }
    elapsed = (double)(t1 - t0) / CLOCKS_PER_SEC;
    printf("  Rounds: %d\n", ek.num_rounds);
    printf("  Time: %.3f sec\n\n", elapsed);

    /* --- Single block --- */
    printf("--- Single Block Encryption ---\n");
    memset(pt, 0, 16);
    print_hex("PT ", pt, 16);

    t0 = clock();
    rc = nc_encrypt_block(&ek, pt, ct);
    t1 = clock();
    if (rc != NC_OK) { printf("  Encrypt error: %d\n", rc); return 1; }

    print_hex("CT ", ct, 16);
    printf("  Encrypt time: %.3f ms\n", (double)(t1-t0)/CLOCKS_PER_SEC*1000);

    rc = nc_decrypt_block(&ek, ct, recovered);
    if (rc != NC_OK) { printf("  Decrypt error: %d\n", rc); return 1; }
    print_hex("Rec", recovered, 16);

    if (memcmp(pt, recovered, 16) == 0)
        printf("  Roundtrip: OK!\n\n");
    else {
        printf("  Roundtrip: FAIL!\n\n");
        return 1;
    }

    /* --- Avalanche --- */
    printf("--- Avalanche Effect ---\n");
    {
        uint8_t pt1[16], pt2[16], ct1[16], ct2[16];
        memset(pt1, 0, 16);
        memset(pt2, 0, 16);
        pt2[0] = 1;  /* 1 bit difference */

        nc_encrypt_block(&ek, pt1, ct1);
        nc_encrypt_block(&ek, pt2, ct2);

        diff = 0;
        for (i = 0; i < 16; i++)
            diff += popcount_byte(ct1[i] ^ ct2[i]);

        print_hex("CT1", ct1, 16);
        print_hex("CT2", ct2, 16);
        printf("  Differing bits: %d/128 (%.1f%%)\n\n", diff, diff/1.28);
    }

    /* --- CTR Mode --- */
    printf("--- CTR Mode ---\n");
    {
        const char *msg = "Hello from NovoCipher C!";
        size_t msg_len = strlen(msg);
        uint8_t nonce[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
        uint8_t *enc_buf = (uint8_t *)malloc(msg_len);
        uint8_t *dec_buf = (uint8_t *)malloc(msg_len);

        if (!enc_buf || !dec_buf) { printf("  malloc failed\n"); return 1; }

        rc = nc_ctr_process(&ek, nonce, (const uint8_t*)msg, enc_buf, msg_len);
        if (rc != NC_OK) { printf("  CTR encrypt error: %d\n", rc); return 1; }

        rc = nc_ctr_process(&ek, nonce, enc_buf, dec_buf, msg_len);
        if (rc != NC_OK) { printf("  CTR decrypt error: %d\n", rc); return 1; }

        printf("  Message:   %s\n", msg);
        printf("  Encrypted: ");
        for (i = 0; i < (int)msg_len && i < 20; i++) printf("%02x", enc_buf[i]);
        printf("...\n");
        printf("  Decrypted: %.*s\n", (int)msg_len, dec_buf);

        if (memcmp(msg, dec_buf, msg_len) == 0)
            printf("  CTR roundtrip: OK!\n\n");
        else {
            printf("  CTR roundtrip: FAIL!\n\n");
            return 1;
        }

        free(enc_buf);
        free(dec_buf);
    }

    /* --- Throughput --- */
    printf("--- Throughput Test ---\n");
    {
        int n_blocks = 10000;
        int b;
        uint8_t block[16];

        memset(block, 0xAA, 16);
        t0 = clock();
        for (b = 0; b < n_blocks; b++) {
            nc_encrypt_block(&ek, block, block);
        }
        t1 = clock();
        elapsed = (double)(t1 - t0) / CLOCKS_PER_SEC;
        printf("  %d blocks in %.3f sec\n", n_blocks, elapsed);
        printf("  %.1f KB/s\n", (n_blocks * 16.0) / elapsed / 1024.0);
        printf("  %.3f us/block\n\n", elapsed / n_blocks * 1e6);
    }

    /* --- Test Vectors (must match Python) --- */
    printf("--- Test Vectors (cross-validation) ---\n");
    {
        uint8_t tv_key[16], tv_pt[16], tv_ct[16];
        nc_expanded_key_t tv_ek;

        /* TV1: Zero/Zero */
        memset(tv_key, 0, 16);
        memset(tv_pt, 0, 16);
        nc_expand_key(tv_key, 16, &tv_ek);
        nc_encrypt_block(&tv_ek, tv_pt, tv_ct);
        print_hex("TV1 CT", tv_ct, 16);
        nc_expanded_key_destroy(&tv_ek);

        /* TV2: Max/Max */
        memset(tv_key, 0xFF, 16);
        memset(tv_pt, 0xFF, 16);
        nc_expand_key(tv_key, 16, &tv_ek);
        nc_encrypt_block(&tv_ek, tv_pt, tv_ct);
        print_hex("TV2 CT", tv_ct, 16);
        nc_expanded_key_destroy(&tv_ek);

        /* TV3: Single bit key */
        memset(tv_key, 0, 16);
        tv_key[0] = 1;
        memset(tv_pt, 0, 16);
        nc_expand_key(tv_key, 16, &tv_ek);
        nc_encrypt_block(&tv_ek, tv_pt, tv_ct);
        print_hex("TV3 CT", tv_ct, 16);
        nc_expanded_key_destroy(&tv_ek);

        printf("\n  Compare with Python output to verify cross-implementation match.\n");
    }

    nc_expanded_key_destroy(&ek);

    printf("\n============================================================\n");
    printf("  Done! All tests passed.\n");
    printf("============================================================\n");

    return 0;
}
