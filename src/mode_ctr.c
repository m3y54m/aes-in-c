/**
 * @file mode_ctr.c
 * @brief CTR (Counter) mode: AES as a stream cipher.
 *
 * @details Read docs/14-ctr.md alongside this file.
 *
 *     keystream block i = AES(K, counter block i)
 *     C_i = P_i XOR keystream block i          (and P_i = C_i XOR keystream block i)
 *
 * The counter block starts at a value chosen by the caller (usually a nonce
 * followed by a block counter) and goes up by one for every block. Only the
 * AES *encryption* direction is ever used, and no padding is needed: the last
 * keystream block is simply cut to the length of the message.
 */

#include "aes_internal.h"
#include <string.h>

void ctr_increment(uint8_t counter[AES_BLOCK_SIZE], size_t width)
{
    // Like adding 1 on paper: every byte gets the carry from the byte to its right.
    // All `width` bytes are visited, even when the carry is already 0, so the time
    // taken never depends on the counter. That matters for GCM with an IV that is
    // not 12 bytes long: its counter is derived from the secret hash key H.
    unsigned carry = 1;
    for (size_t i = 0; i < width; i++)
    {
        uint8_t*       byte = &counter[AES_BLOCK_SIZE - 1 - i];
        const unsigned sum  = *byte + carry;
        *byte               = (uint8_t)sum;
        carry               = sum >> 8;
    }
}

void ctr_xor_keystream(const aes_context_t* ctx, uint8_t counter[AES_BLOCK_SIZE], size_t counter_width,
                       const uint8_t* input, uint8_t* output, size_t length)
{
    uint8_t keystream[AES_BLOCK_SIZE];
    for (size_t offset = 0; offset < length; offset += AES_BLOCK_SIZE)
    {
        (void)aes_encrypt_block(ctx, counter, keystream); // the caller checked the context
        ctr_increment(counter, counter_width);

        const size_t remaining = length - offset;
        const size_t n         = remaining < AES_BLOCK_SIZE ? remaining : AES_BLOCK_SIZE; // the last block may be short
        for (size_t j = 0; j < n; j++)
            output[offset + j] = input[offset + j] ^ keystream[j];
    }
    aes_secure_zero(keystream, sizeof(keystream));
}

aes_error_t aes_ctr_crypt(const aes_context_t* ctx, const uint8_t initial_counter[AES_BLOCK_SIZE], const uint8_t* input,
                          uint8_t* output, size_t length)
{
    if (!ctx || ctx->num_rounds == 0 || !initial_counter || (length > 0 && (!input || !output)))
        return AES_ERROR_INVALID_ARGUMENT;

    uint8_t counter[AES_BLOCK_SIZE];
    memcpy(counter, initial_counter, AES_BLOCK_SIZE);
    // SP 800-38A leaves the counter increment open; here the whole block counts up as one 128-bit number.
    ctr_xor_keystream(ctx, counter, AES_BLOCK_SIZE, input, output, length);
    return AES_SUCCESS;
}
