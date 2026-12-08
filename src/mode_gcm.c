/**
 * @file mode_gcm.c
 * @brief GCM (Galois/Counter Mode): CTR encryption plus an authentication tag.
 *
 * @details Read docs/15-gcm.md alongside this file. The algorithm is NIST SP 800-38D:
 *
 *     H   = AES(K, 0^128)                         the hash key
 *     J0  = IV || 00000001          (12-byte IV)  the first counter block
 *     C   = CTR encryption of P, starting at J0 + 1 (only the last 32 bits count)
 *     S   = GHASH_H(A || pad || C || pad || len(A) || len(C))
 *     tag = S XOR AES(K, J0)
 *
 * GHASH is a polynomial evaluated at H in the finite field GF(2^128), the big
 * brother of the GF(2^8) of chapter 4.
 */

#include "aes_internal.h"
#include <string.h>

/** The reduction constant: x^128 = x^7 + x^2 + x + 1, written in GCM's reflected bit order. */
#define GF128_REDUCTION 0xe1

/** GCM counts blocks in the last 4 bytes (32 bits) of the counter block. */
#define GCM_COUNTER_WIDTH 4

/** The longest message: the 32-bit block counter allows 2^32 - 2 blocks after J0. */
#define GCM_MAX_LENGTH ((((uint64_t)1 << 32) - 2) * AES_BLOCK_SIZE)

/**
 * @brief Multiplies x by y in GF(2^128) with GCM's bit order (SP 800-38D, Algorithm 1). The result goes into x.
 *
 * @details This is the "Russian peasant" multiplication of gf_mul() in chapter 4,
 * on 128-bit numbers. GCM stores the coefficient of x^0 in the HIGHEST bit of
 * byte 0, so "multiply by x" is a shift to the RIGHT, and the bit that falls off
 * the end is reduced by XORing 0xe1 into byte 0.
 *
 * Every step uses masks instead of if statements, so the time taken does not
 * depend on the secret hash key H (see chapter 16).
 */
static void gf128_mul(uint8_t x[AES_BLOCK_SIZE], const uint8_t y[AES_BLOCK_SIZE])
{
    uint8_t z[AES_BLOCK_SIZE] = {0}; // the product so far
    uint8_t v[AES_BLOCK_SIZE];       // y * x^i
    memcpy(v, y, AES_BLOCK_SIZE);

    for (size_t i = 0; i < 128; i++)
    {
        // If bit i of x (the coefficient of x^i) is set, add v = y * x^i to the product.
        const uint8_t bit  = (uint8_t)((x[i / 8] >> (7 - (i % 8))) & 1);
        const uint8_t mask = (uint8_t)(0U - bit); // 0xff if the bit is set, 0x00 if not
        for (size_t j = 0; j < AES_BLOCK_SIZE; j++)
            z[j] ^= v[j] & mask;

        // v = v * x: shift right by one bit; reduce if the x^127 coefficient fell off.
        const uint8_t carry = (uint8_t)(0U - (v[AES_BLOCK_SIZE - 1] & 1U));
        for (size_t j = AES_BLOCK_SIZE - 1; j > 0; j--)
            v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        v[0] = (uint8_t)((v[0] >> 1) ^ (GF128_REDUCTION & carry));
    }

    memcpy(x, z, AES_BLOCK_SIZE);
    aes_secure_zero(v, sizeof(v));
    aes_secure_zero(z, sizeof(z));
}

/** @brief Feeds data into GHASH: y = (y XOR block) * H for every 16-byte block, the last one padded with zeros. */
static void ghash_update(uint8_t y[AES_BLOCK_SIZE], const uint8_t h[AES_BLOCK_SIZE], const uint8_t* data, size_t length)
{
    for (size_t offset = 0; offset < length; offset += AES_BLOCK_SIZE)
    {
        const size_t remaining = length - offset;
        const size_t n         = remaining < AES_BLOCK_SIZE ? remaining : AES_BLOCK_SIZE;
        for (size_t j = 0; j < n; j++)
            y[j] ^= data[offset + j];
        gf128_mul(y, h);
    }
}

/** @brief Writes a 64-bit number as 8 big-endian bytes. */
static void store_be64(uint8_t out[8], uint64_t value)
{
    for (size_t i = 0; i < 8; i++)
        out[i] = (uint8_t)(value >> (56 - (8 * i)));
}

/** @brief Feeds the final block into GHASH: the two lengths in bits, as 64-bit big-endian numbers. */
static void ghash_lengths(uint8_t y[AES_BLOCK_SIZE], const uint8_t h[AES_BLOCK_SIZE], size_t first_length,
                          size_t second_length)
{
    uint8_t block[AES_BLOCK_SIZE];
    store_be64(block, (uint64_t)first_length * 8);
    store_be64(block + 8, (uint64_t)second_length * 8);
    ghash_update(y, h, block, AES_BLOCK_SIZE);
}

/** @brief Computes H and the first counter block J0 from the IV. */
static void gcm_setup(const aes_context_t* ctx, const uint8_t* iv, size_t iv_length, uint8_t h[AES_BLOCK_SIZE],
                      uint8_t j0[AES_BLOCK_SIZE])
{
    const uint8_t zeros[AES_BLOCK_SIZE] = {0};
    (void)aes_encrypt_block(ctx, zeros, h); // H = AES(K, 0^128); the caller checked the context

    if (iv_length == 12)
    {
        // The recommended case: J0 = IV || 00 00 00 01.
        memcpy(j0, iv, 12);
        j0[12] = 0;
        j0[13] = 0;
        j0[14] = 0;
        j0[15] = 1;
    }
    else
    {
        // Any other IV length: J0 = GHASH(IV, padded, followed by 0^64 and the IV length in bits).
        memset(j0, 0, AES_BLOCK_SIZE);
        ghash_update(j0, h, iv, iv_length);
        ghash_lengths(j0, h, 0, iv_length);
    }
}

/** @brief tag = GHASH(A, C) XOR AES(K, J0). */
static void gcm_tag(const aes_context_t* ctx, const uint8_t h[AES_BLOCK_SIZE], const uint8_t j0[AES_BLOCK_SIZE],
                    const uint8_t* aad, size_t aad_length, const uint8_t* ciphertext, size_t length,
                    uint8_t tag[AES_GCM_TAG_SIZE])
{
    uint8_t s[AES_BLOCK_SIZE] = {0};
    uint8_t mask[AES_BLOCK_SIZE];
    ghash_update(s, h, aad, aad_length);
    ghash_update(s, h, ciphertext, length);
    ghash_lengths(s, h, aad_length, length);

    (void)aes_encrypt_block(ctx, j0, mask);
    for (size_t i = 0; i < AES_GCM_TAG_SIZE; i++)
        tag[i] = s[i] ^ mask[i];
}

static aes_error_t check_arguments(const aes_context_t* ctx, const uint8_t* iv, size_t iv_length, const uint8_t* aad,
                                   size_t aad_length, const uint8_t* input, const uint8_t* output, size_t length,
                                   const uint8_t* tag)
{
    if (!ctx || ctx->num_rounds == 0 || !iv || !tag || (aad_length > 0 && !aad) || (length > 0 && (!input || !output)))
        return AES_ERROR_INVALID_ARGUMENT;
    if (iv_length == 0 || (uint64_t)length > GCM_MAX_LENGTH)
        return AES_ERROR_INVALID_LENGTH;
    return AES_SUCCESS;
}

aes_error_t aes_gcm_encrypt(const aes_context_t* ctx, const uint8_t* iv, size_t iv_length, const uint8_t* aad,
                            size_t aad_length, const uint8_t* plaintext, uint8_t* ciphertext, size_t length,
                            uint8_t tag[AES_GCM_TAG_SIZE])
{
    aes_error_t err = check_arguments(ctx, iv, iv_length, aad, aad_length, plaintext, ciphertext, length, tag);
    if (err != AES_SUCCESS)
        return err;

    uint8_t h[AES_BLOCK_SIZE];
    uint8_t j0[AES_BLOCK_SIZE];
    uint8_t counter[AES_BLOCK_SIZE];
    gcm_setup(ctx, iv, iv_length, h, j0);

    // Encrypt with CTR mode, starting one block after J0 (J0 itself is kept for the tag).
    memcpy(counter, j0, AES_BLOCK_SIZE);
    ctr_increment(counter, GCM_COUNTER_WIDTH); // J0 + 1
    ctr_xor_keystream(ctx, counter, GCM_COUNTER_WIDTH, plaintext, ciphertext, length);

    gcm_tag(ctx, h, j0, aad, aad_length, ciphertext, length, tag);
    aes_secure_zero(h, sizeof(h));
    return AES_SUCCESS;
}

aes_error_t aes_gcm_decrypt(const aes_context_t* ctx, const uint8_t* iv, size_t iv_length, const uint8_t* aad,
                            size_t aad_length, const uint8_t* ciphertext, uint8_t* plaintext, size_t length,
                            const uint8_t tag[AES_GCM_TAG_SIZE])
{
    aes_error_t err = check_arguments(ctx, iv, iv_length, aad, aad_length, ciphertext, plaintext, length, tag);
    if (err != AES_SUCCESS)
        return err;

    uint8_t h[AES_BLOCK_SIZE];
    uint8_t j0[AES_BLOCK_SIZE];
    uint8_t expected[AES_GCM_TAG_SIZE];
    gcm_setup(ctx, iv, iv_length, h, j0);

    // Check the tag BEFORE decrypting anything: a modified message is never decrypted at all.
    gcm_tag(ctx, h, j0, aad, aad_length, ciphertext, length, expected);
    uint8_t difference = 0;
    for (size_t i = 0; i < AES_GCM_TAG_SIZE; i++)
        difference |= expected[i] ^ tag[i]; // look at every byte, so the time doesn't reveal the first wrong one
    aes_secure_zero(h, sizeof(h));
    if (difference != 0)
        return AES_ERROR_AUTHENTICATION_FAILED;

    uint8_t counter[AES_BLOCK_SIZE];
    memcpy(counter, j0, AES_BLOCK_SIZE);
    ctr_increment(counter, GCM_COUNTER_WIDTH); // J0 + 1
    ctr_xor_keystream(ctx, counter, GCM_COUNTER_WIDTH, ciphertext, plaintext, length);
    return AES_SUCCESS;
}
