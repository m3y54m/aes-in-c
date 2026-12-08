/**
 * @file test_modes.c
 * @brief Tests for the key context and the modes of operation.
 *
 * @details The test vectors come from NIST SP 800-38A, Appendix F (ECB, CBC
 * and CTR) and from the GCM specification by McGrew and Viega (GCM). They are
 * written as hex strings so they can be compared with the documents directly.
 * The sections follow the chapters of the course in docs/.
 */

#include "aes.h"
#include "aes_internal.h"
#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(condition)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(condition))                                                                                              \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                                       \
            failures++;                                                                                                \
        }                                                                                                              \
    } while (0)

/** Big enough for every message used below. */
#define MAX_MESSAGE 128

/** @brief Returns the value (0-15) of one lower-case hex digit. */
static uint8_t hex_digit(char ch)
{
    return (uint8_t)((ch <= '9') ? ch - '0' : ch - 'a' + 10);
}

/** @brief Converts a lower-case hex string into bytes. Returns the number of bytes written. */
static size_t from_hex(const char* hex, uint8_t* out, size_t max_len)
{
    size_t len = strlen(hex) / 2;
    if (len > max_len)
        return 0;
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)((hex_digit(hex[2 * i]) << 4) | hex_digit(hex[(2 * i) + 1]));
    return len;
}

/** @brief Returns 1 if the bytes equal the hex string. */
static int equals_hex(const uint8_t* data, size_t len, const char* hex)
{
    uint8_t expected[MAX_MESSAGE];
    return from_hex(hex, expected, sizeof(expected)) == len && memcmp(data, expected, len) == 0;
}

// NIST SP 800-38A, Appendix F: the same four plaintext blocks are used for every mode.
static const char* const SP800_38A_PLAINTEXT = "6bc1bee22e409f96e93d7e117393172a"
                                               "ae2d8a571e03ac9c9eb76fac45af8e51"
                                               "30c81c46a35ce411e5fbc1191a0a52ef"
                                               "f69f2445df4f9b17ad2b417be66c3710";
static const char* const SP800_38A_KEY_128   = "2b7e151628aed2a6abf7158809cf4f3c";
static const char* const SP800_38A_KEY_256   = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

/** @brief Initialises a context from a hex key of 32 or 64 digits (AES-128 or AES-256). */
static void init_hex(aes_context_t* ctx, const char* key_hex)
{
    uint8_t key[32];
    size_t  key_len = from_hex(key_hex, key, sizeof(key));
    CHECK(aes_init(ctx, key, key_len == 32 ? AES_KEY_SIZE_256 : AES_KEY_SIZE_128) == AES_SUCCESS);
}

/* ============================================================================
 * Chapter 12: the key context
 * ========================================================================= */

static void test_key_context(void)
{
    // FIPS-197 Appendix B: one block through the context API.
    aes_context_t ctx;
    uint8_t       block[AES_BLOCK_SIZE];
    init_hex(&ctx, SP800_38A_KEY_128);
    from_hex("3243f6a8885a308d313198a2e0370734", block, sizeof(block));
    CHECK(aes_encrypt_block(&ctx, block, block) == AES_SUCCESS); // in place
    CHECK(equals_hex(block, sizeof(block), "3925841d02dc09fbdc118597196a0b32"));
    CHECK(aes_decrypt_block(&ctx, block, block) == AES_SUCCESS);
    CHECK(equals_hex(block, sizeof(block), "3243f6a8885a308d313198a2e0370734"));

    // A cleared context holds no key material and refuses to work.
    aes_clear(&ctx);
    uint8_t zeros[AES_MAX_EXPANDED_KEY_SIZE] = {0};
    CHECK(memcmp(ctx.round_keys, zeros, sizeof(zeros)) == 0);
    CHECK(aes_encrypt_block(&ctx, block, block) == AES_ERROR_INVALID_ARGUMENT);

    CHECK(aes_init(NULL, block, AES_KEY_SIZE_128) == AES_ERROR_INVALID_ARGUMENT);
    CHECK(aes_init(&ctx, NULL, AES_KEY_SIZE_128) == AES_ERROR_INVALID_ARGUMENT);
    // Deliberately pass an invalid key size to check that it is rejected.
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    CHECK(aes_init(&ctx, block, (aes_key_size_t)20) == AES_ERROR_UNSUPPORTED_KEY_SIZE);
}

/* ============================================================================
 * Chapter 12: ECB (SP 800-38A F.1.1 and F.1.5)
 * ========================================================================= */

static void check_ecb(const char* key_hex, const char* ciphertext_hex)
{
    aes_context_t ctx;
    uint8_t       plaintext[MAX_MESSAGE];
    uint8_t       buffer[MAX_MESSAGE];
    size_t        len = from_hex(SP800_38A_PLAINTEXT, plaintext, sizeof(plaintext));
    init_hex(&ctx, key_hex);

    CHECK(aes_ecb_encrypt(&ctx, plaintext, buffer, len) == AES_SUCCESS);
    CHECK(equals_hex(buffer, len, ciphertext_hex));
    CHECK(aes_ecb_decrypt(&ctx, buffer, buffer, len) == AES_SUCCESS);
    CHECK(memcmp(buffer, plaintext, len) == 0);
    aes_clear(&ctx);
}

static void test_ecb(void)
{
    check_ecb(SP800_38A_KEY_128, "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
                                 "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4");
    check_ecb(SP800_38A_KEY_256, "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870"
                                 "b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7");

    // The weakness of ECB: equal plaintext blocks give equal ciphertext blocks.
    aes_context_t ctx;
    uint8_t       message[32];
    uint8_t       ciphertext[32];
    memcpy(message, "YELLOW SUBMARINEYELLOW SUBMARINE", sizeof(message));
    init_hex(&ctx, SP800_38A_KEY_128);
    CHECK(aes_ecb_encrypt(&ctx, message, ciphertext, sizeof(ciphertext)) == AES_SUCCESS);
    CHECK(memcmp(ciphertext, ciphertext + 16, 16) == 0);

    CHECK(aes_ecb_encrypt(&ctx, message, ciphertext, 17) == AES_ERROR_INVALID_LENGTH);
    CHECK(aes_ecb_encrypt(&ctx, NULL, ciphertext, 16) == AES_ERROR_INVALID_ARGUMENT);
    CHECK(aes_ecb_encrypt(&ctx, NULL, NULL, 0) == AES_SUCCESS); // an empty message is fine
    aes_clear(&ctx);
}

int main(void)
{
    test_key_context();
    test_ecb();

    if (failures > 0)
    {
        fprintf(stderr, "%d check(s) failed.\n", failures);
        return 1;
    }
    printf("All mode tests passed.\n");
    return 0;
}
