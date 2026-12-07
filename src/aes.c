/**
 * @file aes.c
 * @brief The AES cipher and inverse cipher, built from the individual steps.
 *
 * @details Read docs/10-encryption.md and docs/11-decryption.md alongside
 * this file. The individual transformations are implemented in their own
 * files (see aes_internal.h).
 */

#include "aes_internal.h"
#include <stddef.h>
#include <stdint.h>

/**
 * @brief Overwrites memory with zeros in a way the compiler may not optimize away.
 * @details Key material should not be left lying around in memory after use.
 */
static void secure_zero_memory(void* ptr, size_t n)
{
    volatile uint8_t* vptr = (volatile uint8_t*)ptr;
    while (n--)
        *vptr++ = 0;
}

void state_from_bytes(aes_state_t* state, const uint8_t bytes[AES_BLOCK_SIZE])
{
    // Bytes fill the state column by column: in[0..3] is column 0, in[4..7] is column 1, ...
    for (int r = 0; r < AES_STATE_DIM; r++)
        for (int c = 0; c < AES_STATE_DIM; c++)
            (*state)[r][c] = bytes[r + (AES_STATE_DIM * c)];
}

void state_to_bytes(aes_state_t* state, uint8_t bytes[AES_BLOCK_SIZE])
{
    for (int r = 0; r < AES_STATE_DIM; r++)
        for (int c = 0; c < AES_STATE_DIM; c++)
            bytes[r + (AES_STATE_DIM * c)] = (*state)[r][c];
}

/**
 * @brief The AES cipher (FIPS-197 section 5.1) applied to one state.
 * @param[in,out] state The block being encrypted.
 * @param[in] expanded_key The key schedule: round key i starts at expanded_key + 16 * i.
 * @param[in] num_rounds Nr (10, 12 or 14).
 */
static void cipher(aes_state_t* state, const uint8_t* expanded_key, size_t num_rounds)
{
    add_round_key(state, expanded_key);

    for (size_t round = 1; round < num_rounds; round++)
    {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, expanded_key + (AES_BLOCK_SIZE * round));
    }

    // The final round has no MixColumns.
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, expanded_key + (AES_BLOCK_SIZE * num_rounds));
}

/**
 * @brief The AES inverse cipher (FIPS-197 section 5.3): every step of cipher()
 * undone, in reverse order, using the round keys from last to first.
 */
static void inv_cipher(aes_state_t* state, const uint8_t* expanded_key, size_t num_rounds)
{
    add_round_key(state, expanded_key + (AES_BLOCK_SIZE * num_rounds));

    for (size_t round = num_rounds - 1; round >= 1; round--)
    {
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, expanded_key + (AES_BLOCK_SIZE * round));
        inv_mix_columns(state);
    }

    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(state, expanded_key);
}

typedef void (*cipher_fn)(aes_state_t* state, const uint8_t* expanded_key, size_t num_rounds);

/** @brief Shared driver for aes_encrypt() and aes_decrypt(). */
static aes_error_t process_block(cipher_fn fn, const uint8_t* input, uint8_t* output, const uint8_t* key,
                                 aes_key_size_t key_size)
{
    if (!input || !output || !key)
        return AES_ERROR_INVALID_ARGUMENT;

    const size_t num_rounds = aes_num_rounds(key_size);
    if (num_rounds == 0)
        return AES_ERROR_UNSUPPORTED_KEY_SIZE;

    uint8_t      expanded_key[AES_MAX_EXPANDED_KEY_SIZE];
    const size_t expanded_key_size = AES_BLOCK_SIZE * (num_rounds + 1);
    aes_expand_key(expanded_key, key, key_size, expanded_key_size);

    aes_state_t state;
    state_from_bytes(&state, input);
    fn(&state, expanded_key, num_rounds);
    state_to_bytes(&state, output);

    secure_zero_memory(expanded_key, sizeof(expanded_key));
    secure_zero_memory(&state, sizeof(state));
    return AES_SUCCESS;
}

aes_error_t aes_encrypt(const uint8_t* plaintext, uint8_t* ciphertext, const uint8_t* key, aes_key_size_t key_size)
{
    return process_block(cipher, plaintext, ciphertext, key, key_size);
}

aes_error_t aes_decrypt(const uint8_t* ciphertext, uint8_t* plaintext, const uint8_t* key, aes_key_size_t key_size)
{
    return process_block(inv_cipher, ciphertext, plaintext, key, key_size);
}

const char* aes_error_to_string(aes_error_t error_code)
{
    switch (error_code)
    {
        case AES_SUCCESS:
            return "Success";
        case AES_ERROR_UNSUPPORTED_KEY_SIZE:
            return "Unsupported key size";
        case AES_ERROR_MEMORY_ALLOCATION_FAILED:
            return "Memory allocation failed";
        case AES_ERROR_INVALID_ARGUMENT:
            return "Invalid argument (NULL pointer)";
        default:
            return "An unknown error occurred";
    }
}
