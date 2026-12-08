/**
 * @file aes.c
 * @brief The AES cipher and inverse cipher, built from the individual steps.
 *
 * @details Read docs/10-encryption.md and docs/11-decryption.md alongside
 * this file. The individual transformations are implemented in their own
 * files (see aes_internal.h). The key context at the end of the file belongs
 * to docs/12-modes-and-ecb.md.
 */

#include "aes_internal.h"
#include <stddef.h>
#include <stdint.h>

void aes_secure_zero(void* ptr, size_t n)
{
    // Writing through a volatile pointer stops the compiler from removing the
    // loop as a "dead store", even though the memory is never read again.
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

/* ============================================================================
 * The key context: expand the key once, then encrypt many blocks
 * ========================================================================= */

aes_error_t aes_init(aes_context_t* ctx, const uint8_t* key, aes_key_size_t key_size)
{
    if (!ctx || !key)
        return AES_ERROR_INVALID_ARGUMENT;

    const size_t num_rounds = aes_num_rounds(key_size);
    if (num_rounds == 0)
        return AES_ERROR_UNSUPPORTED_KEY_SIZE;

    aes_expand_key(ctx->round_keys, key, key_size, AES_BLOCK_SIZE * (num_rounds + 1));
    ctx->num_rounds = num_rounds;
    return AES_SUCCESS;
}

typedef void (*cipher_fn)(aes_state_t* state, const uint8_t* expanded_key, size_t num_rounds);

/** @brief Shared driver for aes_encrypt_block() and aes_decrypt_block(). */
static aes_error_t process_block(cipher_fn fn, const aes_context_t* ctx, const uint8_t* input, uint8_t* output)
{
    if (!ctx || !input || !output || ctx->num_rounds == 0)
        return AES_ERROR_INVALID_ARGUMENT;

    aes_state_t state;
    state_from_bytes(&state, input);
    fn(&state, ctx->round_keys, ctx->num_rounds);
    state_to_bytes(&state, output);

    aes_secure_zero(&state, sizeof(state));
    return AES_SUCCESS;
}

aes_error_t aes_encrypt_block(const aes_context_t* ctx, const uint8_t input[AES_BLOCK_SIZE],
                              uint8_t output[AES_BLOCK_SIZE])
{
    return process_block(cipher, ctx, input, output);
}

aes_error_t aes_decrypt_block(const aes_context_t* ctx, const uint8_t input[AES_BLOCK_SIZE],
                              uint8_t output[AES_BLOCK_SIZE])
{
    return process_block(inv_cipher, ctx, input, output);
}

void aes_clear(aes_context_t* ctx)
{
    if (!ctx)
        return;
    aes_secure_zero(ctx->round_keys, sizeof(ctx->round_keys));
    ctx->num_rounds = 0;
}

/* ============================================================================
 * One block, one key: expands the key, uses it once and wipes it again
 * ========================================================================= */

/** @brief Shared driver for aes_encrypt() and aes_decrypt(). */
static aes_error_t one_shot(int encrypt, const uint8_t* input, uint8_t* output, const uint8_t* key,
                            aes_key_size_t key_size)
{
    if (!input || !output)
        return AES_ERROR_INVALID_ARGUMENT;

    aes_context_t ctx;
    aes_error_t   err = aes_init(&ctx, key, key_size);
    if (err == AES_SUCCESS)
        err = encrypt ? aes_encrypt_block(&ctx, input, output) : aes_decrypt_block(&ctx, input, output);
    aes_clear(&ctx);
    return err;
}

aes_error_t aes_encrypt(const uint8_t* plaintext, uint8_t* ciphertext, const uint8_t* key, aes_key_size_t key_size)
{
    return one_shot(1, plaintext, ciphertext, key, key_size);
}

aes_error_t aes_decrypt(const uint8_t* ciphertext, uint8_t* plaintext, const uint8_t* key, aes_key_size_t key_size)
{
    return one_shot(0, ciphertext, plaintext, key, key_size);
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
            return "Invalid argument (NULL pointer or uninitialised context)";
        case AES_ERROR_INVALID_LENGTH:
            return "Invalid length";
        case AES_ERROR_INVALID_PADDING:
            return "Invalid padding";
        case AES_ERROR_AUTHENTICATION_FAILED:
            return "Authentication failed: the message or its tag was modified";
        default:
            return "An unknown error occurred";
    }
}
