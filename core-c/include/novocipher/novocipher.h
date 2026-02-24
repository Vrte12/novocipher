/**
 * NovoCipher — Public API
 *
 * A novel block cipher based on quasigroup operations
 * with CA-driven dynamic palette switching.
 *
 * Block size: 128 bits (16 bytes)
 * Key sizes:  128 or 256 bits
 * Rounds:     16 (128-bit key) or 20 (256-bit key)
 */

#ifndef NOVOCIPHER_H
#define NOVOCIPHER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* DLL export/import for Windows */
#ifdef _WIN32
  #ifdef NC_BUILD_DLL
    #define NC_API __declspec(dllexport)
  #elif defined(NC_DLL)
    #define NC_API __declspec(dllimport)
  #else
    #define NC_API
  #endif
#else
  #define NC_API
#endif

/* Constants */
#define NC_BLOCK_SIZE     16
#define NC_KEY_SIZE_128   16
#define NC_KEY_SIZE_256   32
#define NC_NONCE_SIZE     12
#define NC_PALETTE_SIZE    8
#define NC_QG_ORDER      256
#define NC_ROUNDS_128     16
#define NC_ROUNDS_256     20
#define NC_MAX_ROUNDS     20
#define NC_SHUFFLE_STEPS  10000

/* Error codes */
#define NC_OK              0
#define NC_ERR_NULL_PTR   -1
#define NC_ERR_KEY_LEN    -2
#define NC_ERR_DATA_LEN   -3
#define NC_ERR_PADDING    -4
#define NC_ERR_OVERFLOW   -5

/* CA parameters */
#define NC_CA_CELLS       16
#define NC_CA_STATES       8
#define NC_CA_COEFF_L      5
#define NC_CA_COEFF_C      3
#define NC_CA_COEFF_R      7

/**
 * Expanded key structure.
 *
 * Contains all precomputed round materials:
 * - 8 quasigroup multiplication tables (256x256 each)
 * - 8 quasigroup division tables (256x256 each)
 * - CA initial state
 * - Round keys and constants
 */
typedef struct nc_expanded_key {
    uint8_t qg_mul[NC_PALETTE_SIZE][NC_QG_ORDER][NC_QG_ORDER];
    uint8_t qg_div[NC_PALETTE_SIZE][NC_QG_ORDER][NC_QG_ORDER];
    uint8_t ca_init[NC_CA_CELLS];
    uint8_t round_keys[NC_MAX_ROUNDS + 1][NC_BLOCK_SIZE];
    uint8_t round_constants[NC_MAX_ROUNDS + 1];
    int num_rounds;
} nc_expanded_key_t;

/**
 * Expand master key into round materials.
 *
 * This is the expensive operation (~50ms). Do it once per key,
 * then use the expanded key for all encrypt/decrypt calls.
 *
 * @param key       Master key bytes
 * @param key_len   16 (128-bit) or 32 (256-bit)
 * @param ek        Output expanded key structure
 * @return          NC_OK on success, negative on error
 */
NC_API int nc_expand_key(const uint8_t *key, size_t key_len,
                         nc_expanded_key_t *ek);

/**
 * Encrypt a single 16-byte block.
 */
NC_API int nc_encrypt_block(const nc_expanded_key_t *ek,
                            const uint8_t plaintext[NC_BLOCK_SIZE],
                            uint8_t ciphertext[NC_BLOCK_SIZE]);

/**
 * Decrypt a single 16-byte block.
 */
NC_API int nc_decrypt_block(const nc_expanded_key_t *ek,
                            const uint8_t ciphertext[NC_BLOCK_SIZE],
                            uint8_t plaintext[NC_BLOCK_SIZE]);

/**
 * CTR mode encrypt/decrypt (symmetric operation).
 *
 * @param ek      Expanded key
 * @param nonce   12-byte nonce
 * @param input   Input data (any length)
 * @param output  Output buffer (same size as input)
 * @param len     Data length in bytes
 * @return        NC_OK on success
 */
NC_API int nc_ctr_process(const nc_expanded_key_t *ek,
                          const uint8_t nonce[NC_NONCE_SIZE],
                          const uint8_t *input,
                          uint8_t *output,
                          size_t len);

/**
 * Securely erase expanded key from memory.
 */
NC_API void nc_expanded_key_destroy(nc_expanded_key_t *ek);

/**
 * Get version string.
 */
NC_API const char* nc_version(void);

#ifdef __cplusplus
}
#endif

#endif /* NOVOCIPHER_H */
