/**
 * @file test_steps.c
 * @brief Unit tests for each individual AES building block.
 *
 * @details Every test uses values printed in FIPS-197 (the AES standard), so
 * each step can be checked in isolation, in the same order as the chapters in
 * docs/. Appendix B of FIPS-197 shows the state after every step of round 1
 * for the key 2b7e1516... and plaintext 3243f6a8...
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

/** @brief Applies a state transformation to 16 bytes and compares with the expected 16 bytes. */
static int transforms_to(void (*step)(aes_state_t*), const uint8_t input[16], const uint8_t expected[16])
{
    aes_state_t state;
    uint8_t     output[AES_BLOCK_SIZE];
    state_from_bytes(&state, input);
    step(&state);
    state_to_bytes(&state, output);
    return memcmp(output, expected, AES_BLOCK_SIZE) == 0;
}

// FIPS-197 Appendix B, round 1 (bytes listed column by column).
static const uint8_t ROUND1_START[16]       = {0x19, 0x3d, 0xe3, 0xbe, 0xa0, 0xf4, 0xe2, 0x2b,
                                               0x9a, 0xc6, 0x8d, 0x2a, 0xe9, 0xf8, 0x48, 0x08};
static const uint8_t ROUND1_SUB_BYTES[16]   = {0xd4, 0x27, 0x11, 0xae, 0xe0, 0xbf, 0x98, 0xf1,
                                               0xb8, 0xb4, 0x5d, 0xe5, 0x1e, 0x41, 0x52, 0x30};
static const uint8_t ROUND1_SHIFT_ROWS[16]  = {0xd4, 0xbf, 0x5d, 0x30, 0xe0, 0xb4, 0x52, 0xae,
                                               0xb8, 0x41, 0x11, 0xf1, 0x1e, 0x27, 0x98, 0xe5};
static const uint8_t ROUND1_MIX_COLUMNS[16] = {0x04, 0x66, 0x81, 0xe5, 0xe0, 0xcb, 0x19, 0x9a,
                                               0x48, 0xf8, 0xd3, 0x7a, 0x28, 0x06, 0x26, 0x4c};
static const uint8_t ROUND1_KEY[16]         = {0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1,
                                               0x23, 0xa3, 0x39, 0x39, 0x2a, 0x6c, 0x76, 0x05};
static const uint8_t ROUND2_START[16]       = {0xa4, 0x9c, 0x7f, 0xf2, 0x68, 0x9f, 0x35, 0x2b,
                                               0x6b, 0x5b, 0xea, 0x43, 0x02, 0x6a, 0x50, 0x49};

static void test_state_mapping(void)
{
    const uint8_t bytes[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    aes_state_t   state;
    uint8_t       back[16];
    state_from_bytes(&state, bytes);
    CHECK(state[0][0] == 0 && state[1][0] == 1 && state[2][0] == 2 && state[3][0] == 3); // first column
    CHECK(state[0][1] == 4 && state[3][3] == 15);
    state_to_bytes(&state, back);
    CHECK(memcmp(bytes, back, 16) == 0);
}

static void test_finite_field(void)
{
    // FIPS-197 section 4.1: {57} + {83} = {d4}
    CHECK(gf_add(0x57, 0x83) == 0xd4);
    // FIPS-197 section 4.2: {57} * {83} = {c1}
    CHECK(gf_mul(0x57, 0x83) == 0xc1);
    // FIPS-197 section 4.2.1: repeated xtime of {57}, and {57} * {13} = {fe}
    CHECK(gf_xtime(0x57) == 0xae);
    CHECK(gf_xtime(0xae) == 0x47);
    CHECK(gf_xtime(0x47) == 0x8e);
    CHECK(gf_xtime(0x8e) == 0x07);
    CHECK(gf_mul(0x57, 0x13) == 0xfe);

    // Every non-zero element has an inverse; zero maps to zero by convention.
    CHECK(gf_inv(0x00) == 0x00);
    CHECK(gf_inv(0x53) == 0xca);
    for (int a = 1; a < 256; a++)
        CHECK(gf_mul((uint8_t)a, gf_inv((uint8_t)a)) == 0x01);
}

static void test_sub_bytes(void)
{
    // The S-box table is exactly "inverse, then affine transform" for every byte.
    for (int x = 0; x < 256; x++)
    {
        CHECK(aes_sbox[x] == compute_sbox_entry((uint8_t)x));
        CHECK(aes_inv_sbox[aes_sbox[x]] == x);
    }
    CHECK(aes_sbox[0x53] == 0xed); // FIPS-197 section 5.1.1 example

    CHECK(transforms_to(sub_bytes, ROUND1_START, ROUND1_SUB_BYTES));
    CHECK(transforms_to(inv_sub_bytes, ROUND1_SUB_BYTES, ROUND1_START));
}

static void test_shift_rows(void)
{
    CHECK(transforms_to(shift_rows, ROUND1_SUB_BYTES, ROUND1_SHIFT_ROWS));
    CHECK(transforms_to(inv_shift_rows, ROUND1_SHIFT_ROWS, ROUND1_SUB_BYTES));
}

static void test_mix_columns(void)
{
    CHECK(transforms_to(mix_columns, ROUND1_SHIFT_ROWS, ROUND1_MIX_COLUMNS));
    CHECK(transforms_to(inv_mix_columns, ROUND1_MIX_COLUMNS, ROUND1_SHIFT_ROWS));
}

static void test_add_round_key(void)
{
    aes_state_t state;
    uint8_t     output[16];
    state_from_bytes(&state, ROUND1_MIX_COLUMNS);
    add_round_key(&state, ROUND1_KEY);
    state_to_bytes(&state, output);
    CHECK(memcmp(output, ROUND2_START, 16) == 0);

    add_round_key(&state, ROUND1_KEY); // XOR twice = no change
    state_to_bytes(&state, output);
    CHECK(memcmp(output, ROUND1_MIX_COLUMNS, 16) == 0);
}

/** @brief Checks word number `index` of an expanded key against an expected 4-byte value. */
static int word_equals(const uint8_t* expanded_key, size_t index, const uint8_t expected[4])
{
    return memcmp(&expanded_key[index * AES_WORD_SIZE], expected, AES_WORD_SIZE) == 0;
}

static void test_key_expansion(void)
{
    uint8_t word[4] = {0x09, 0xcf, 0x4f, 0x3c};
    rot_word(word);
    CHECK(word[0] == 0xcf && word[1] == 0x4f && word[2] == 0x3c && word[3] == 0x09);
    sub_word(word);
    CHECK(word[0] == 0x8a && word[1] == 0x84 && word[2] == 0xeb && word[3] == 0x01);

    CHECK(aes_num_rounds(AES_KEY_SIZE_128) == 10);
    CHECK(aes_num_rounds(AES_KEY_SIZE_192) == 12);
    CHECK(aes_num_rounds(AES_KEY_SIZE_256) == 14);

    uint8_t expanded[AES_MAX_EXPANDED_KEY_SIZE];

    // FIPS-197 Appendix A.1 (AES-128)
    const uint8_t key128[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    aes_expand_key(expanded, key128, AES_KEY_SIZE_128, 176);
    CHECK(word_equals(expanded, 4, (const uint8_t[]){0xa0, 0xfa, 0xfe, 0x17}));
    CHECK(memcmp(&expanded[16], ROUND1_KEY, 16) == 0);
    CHECK(word_equals(expanded, 43, (const uint8_t[]){0xb6, 0x63, 0x0c, 0xa6}));

    // FIPS-197 Appendix A.2 (AES-192)
    const uint8_t key192[24] = {0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b,
                                0x80, 0x90, 0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b};
    aes_expand_key(expanded, key192, AES_KEY_SIZE_192, 208);
    CHECK(word_equals(expanded, 6, (const uint8_t[]){0xfe, 0x0c, 0x91, 0xf7}));
    CHECK(word_equals(expanded, 51, (const uint8_t[]){0x01, 0x00, 0x22, 0x02}));

    // FIPS-197 Appendix A.3 (AES-256): w[12] exercises the extra SubWord step.
    const uint8_t key256[32] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
                                0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
                                0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
    aes_expand_key(expanded, key256, AES_KEY_SIZE_256, 240);
    CHECK(word_equals(expanded, 8, (const uint8_t[]){0x9b, 0xa3, 0x54, 0x11}));
    CHECK(word_equals(expanded, 12, (const uint8_t[]){0xa8, 0xb0, 0x9c, 0x1a}));
    CHECK(word_equals(expanded, 59, (const uint8_t[]){0x70, 0x6c, 0x63, 0x1e}));
}

static void test_invalid_arguments(void)
{
    uint8_t       block[16] = {0};
    const uint8_t key[16]   = {0};
    CHECK(aes_encrypt(NULL, block, key, AES_KEY_SIZE_128) == AES_ERROR_INVALID_ARGUMENT);
    CHECK(aes_decrypt(block, block, NULL, AES_KEY_SIZE_128) == AES_ERROR_INVALID_ARGUMENT);
    // Deliberately pass an invalid key size to check that it is rejected.
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    CHECK(aes_encrypt(block, block, key, (aes_key_size_t)20) == AES_ERROR_UNSUPPORTED_KEY_SIZE);
}

int main(void)
{
    test_state_mapping();
    test_finite_field();
    test_sub_bytes();
    test_shift_rows();
    test_mix_columns();
    test_add_round_key();
    test_key_expansion();
    test_invalid_arguments();

    if (failures > 0)
    {
        fprintf(stderr, "%d check(s) failed.\n", failures);
        return 1;
    }
    printf("All step tests passed.\n");
    return 0;
}
