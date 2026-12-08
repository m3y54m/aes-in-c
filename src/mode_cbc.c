/**
 * @file mode_cbc.c
 * @brief CBC (Cipher Block Chaining) mode.
 *
 * @details Read docs/13-cbc-and-padding.md alongside this file.
 *
 *     C_0 = IV
 *     C_i = AES(K, P_i XOR C_(i-1))            (encryption: one block after the other)
 *     P_i = AES^-1(K, C_i) XOR C_(i-1)         (decryption: every block on its own)
 *
 * Every ciphertext block depends on all the plaintext blocks before it, so
 * equal plaintext blocks give different ciphertext blocks.
 */

#include "aes_internal.h"
#include <string.h>

static aes_error_t check_arguments(const aes_context_t* ctx, const uint8_t* iv, const uint8_t* input,
                                   const uint8_t* output, size_t length)
{
    if (!ctx || ctx->num_rounds == 0 || !iv || (length > 0 && (!input || !output)))
        return AES_ERROR_INVALID_ARGUMENT;
    if (length % AES_BLOCK_SIZE != 0)
        return AES_ERROR_INVALID_LENGTH; // pad the message first, e.g. with aes_pkcs7_pad()
    return AES_SUCCESS;
}

aes_error_t aes_cbc_encrypt(const aes_context_t* ctx, const uint8_t iv[AES_BLOCK_SIZE], const uint8_t* plaintext,
                            uint8_t* ciphertext, size_t length)
{
    aes_error_t err = check_arguments(ctx, iv, plaintext, ciphertext, length);
    if (err != AES_SUCCESS)
        return err;

    uint8_t previous[AES_BLOCK_SIZE]; // C_(i-1), starting with the IV
    uint8_t block[AES_BLOCK_SIZE];
    memcpy(previous, iv, AES_BLOCK_SIZE);

    for (size_t offset = 0; offset < length; offset += AES_BLOCK_SIZE)
    {
        for (size_t j = 0; j < AES_BLOCK_SIZE; j++)
            block[j] = plaintext[offset + j] ^ previous[j];
        (void)aes_encrypt_block(ctx, block, previous); // cannot fail: the arguments were checked above
        memcpy(ciphertext + offset, previous, AES_BLOCK_SIZE);
    }

    aes_secure_zero(block, sizeof(block));
    return AES_SUCCESS;
}

aes_error_t aes_cbc_decrypt(const aes_context_t* ctx, const uint8_t iv[AES_BLOCK_SIZE], const uint8_t* ciphertext,
                            uint8_t* plaintext, size_t length)
{
    aes_error_t err = check_arguments(ctx, iv, ciphertext, plaintext, length);
    if (err != AES_SUCCESS)
        return err;

    uint8_t previous[AES_BLOCK_SIZE]; // C_(i-1), starting with the IV
    uint8_t current[AES_BLOCK_SIZE];  // C_i, saved because decrypting in place overwrites it
    uint8_t block[AES_BLOCK_SIZE];
    memcpy(previous, iv, AES_BLOCK_SIZE);

    for (size_t offset = 0; offset < length; offset += AES_BLOCK_SIZE)
    {
        memcpy(current, ciphertext + offset, AES_BLOCK_SIZE);
        (void)aes_decrypt_block(ctx, current, block); // cannot fail: the arguments were checked above
        for (size_t j = 0; j < AES_BLOCK_SIZE; j++)
            plaintext[offset + j] = block[j] ^ previous[j];
        memcpy(previous, current, AES_BLOCK_SIZE);
    }

    aes_secure_zero(block, sizeof(block));
    return AES_SUCCESS;
}
