/**
 * @file mode_ecb.c
 * @brief ECB (Electronic Codebook) mode: every block encrypted on its own.
 *
 * @details Read docs/12-modes-and-ecb.md alongside this file.
 *
 *     C_i = AES(K, P_i)        P_i = AES^-1(K, C_i)
 *
 * ECB is implemented here to show why it must NOT be used: equal plaintext
 * blocks give equal ciphertext blocks, so patterns in the data survive.
 */

#include "aes_internal.h"

typedef aes_error_t (*block_fn)(const aes_context_t* ctx, const uint8_t input[AES_BLOCK_SIZE],
                                uint8_t output[AES_BLOCK_SIZE]);

/** @brief Applies one block function to every 16-byte block of the message. */
static aes_error_t ecb_process(block_fn fn, const aes_context_t* ctx, const uint8_t* input, uint8_t* output,
                               size_t length)
{
    if (!ctx || ctx->num_rounds == 0 || (length > 0 && (!input || !output)))
        return AES_ERROR_INVALID_ARGUMENT;
    if (length % AES_BLOCK_SIZE != 0)
        return AES_ERROR_INVALID_LENGTH; // ECB cannot encrypt part of a block; pad first (chapter 13)

    for (size_t offset = 0; offset < length; offset += AES_BLOCK_SIZE)
    {
        aes_error_t err = fn(ctx, input + offset, output + offset);
        if (err != AES_SUCCESS)
            return err;
    }
    return AES_SUCCESS;
}

aes_error_t aes_ecb_encrypt(const aes_context_t* ctx, const uint8_t* plaintext, uint8_t* ciphertext, size_t length)
{
    return ecb_process(aes_encrypt_block, ctx, plaintext, ciphertext, length);
}

aes_error_t aes_ecb_decrypt(const aes_context_t* ctx, const uint8_t* ciphertext, uint8_t* plaintext, size_t length)
{
    return ecb_process(aes_decrypt_block, ctx, ciphertext, plaintext, length);
}
