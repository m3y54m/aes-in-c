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

/* ============================================================================
 * Chapter 13: CBC (SP 800-38A F.2.1 and F.2.5) and PKCS#7 padding
 * ========================================================================= */

static const char* const SP800_38A_IV = "000102030405060708090a0b0c0d0e0f";

static void check_cbc(const char* key_hex, const char* ciphertext_hex)
{
    aes_context_t ctx;
    uint8_t       iv[AES_BLOCK_SIZE];
    uint8_t       plaintext[MAX_MESSAGE];
    uint8_t       buffer[MAX_MESSAGE];
    size_t        len = from_hex(SP800_38A_PLAINTEXT, plaintext, sizeof(plaintext));
    from_hex(SP800_38A_IV, iv, sizeof(iv));
    init_hex(&ctx, key_hex);

    CHECK(aes_cbc_encrypt(&ctx, iv, plaintext, buffer, len) == AES_SUCCESS);
    CHECK(equals_hex(buffer, len, ciphertext_hex));
    CHECK(aes_cbc_decrypt(&ctx, iv, buffer, buffer, len) == AES_SUCCESS); // in place
    CHECK(memcmp(buffer, plaintext, len) == 0);
    aes_clear(&ctx);
}

static void test_cbc(void)
{
    check_cbc(SP800_38A_KEY_128, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
                                 "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
    check_cbc(SP800_38A_KEY_256, "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
                                 "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");

    // Unlike ECB, equal plaintext blocks give different ciphertext blocks.
    aes_context_t ctx;
    uint8_t       iv[AES_BLOCK_SIZE];
    uint8_t       message[32];
    uint8_t       ciphertext[32];
    memcpy(message, "YELLOW SUBMARINEYELLOW SUBMARINE", sizeof(message));
    from_hex(SP800_38A_IV, iv, sizeof(iv));
    init_hex(&ctx, SP800_38A_KEY_128);
    CHECK(aes_cbc_encrypt(&ctx, iv, message, ciphertext, sizeof(ciphertext)) == AES_SUCCESS);
    CHECK(memcmp(ciphertext, ciphertext + 16, 16) != 0);

    // A changed bit in C1 garbles P1 and flips the same bit of P2.
    uint8_t decrypted[32];
    ciphertext[0] ^= 0x01;
    CHECK(aes_cbc_decrypt(&ctx, iv, ciphertext, decrypted, sizeof(decrypted)) == AES_SUCCESS);
    CHECK(memcmp(decrypted, message, 16) != 0);
    CHECK(decrypted[16] == (message[16] ^ 0x01) && memcmp(decrypted + 17, message + 17, 15) == 0);

    CHECK(aes_cbc_encrypt(&ctx, iv, message, ciphertext, 20) == AES_ERROR_INVALID_LENGTH);
    CHECK(aes_cbc_encrypt(&ctx, NULL, message, ciphertext, 16) == AES_ERROR_INVALID_ARGUMENT);
    aes_clear(&ctx);
}

static void test_pkcs7_padding(void)
{
    uint8_t buffer[64];
    size_t  padded   = 0;
    size_t  unpadded = 0;

    // "HELLO": 5 bytes, so 11 bytes of value 0x0b are added.
    memcpy(buffer, "HELLO", 5);
    CHECK(aes_pkcs7_pad(buffer, 5, sizeof(buffer), &padded) == AES_SUCCESS);
    CHECK(padded == 16 && equals_hex(buffer, 16, "48454c4c4f0b0b0b0b0b0b0b0b0b0b0b"));

    // A message that fills its last block gets a whole extra block of 0x10.
    memcpy(buffer, "YELLOW SUBMARINE", 16);
    CHECK(aes_pkcs7_pad(buffer, 16, sizeof(buffer), &padded) == AES_SUCCESS);
    CHECK(padded == 32 && buffer[16] == 0x10 && buffer[31] == 0x10);

    // Every length from 0 to 33 bytes survives padding and unpadding.
    for (size_t len = 0; len <= 33; len++)
    {
        memset(buffer, 'A', len);
        CHECK(aes_pkcs7_pad(buffer, len, sizeof(buffer), &padded) == AES_SUCCESS);
        CHECK(padded % AES_BLOCK_SIZE == 0 && padded > len && padded <= len + AES_BLOCK_SIZE);
        CHECK(aes_pkcs7_unpad(buffer, padded, &unpadded) == AES_SUCCESS && unpadded == len);
    }

    // Malformed padding is rejected.
    memcpy(buffer, "HELLO", 5);
    CHECK(aes_pkcs7_pad(buffer, 5, sizeof(buffer), &padded) == AES_SUCCESS);
    buffer[15] = 0x00; // 0 is never a valid padding length
    CHECK(aes_pkcs7_unpad(buffer, 16, &unpadded) == AES_ERROR_INVALID_PADDING);
    buffer[15] = 0x11; // more than one block
    CHECK(aes_pkcs7_unpad(buffer, 16, &unpadded) == AES_ERROR_INVALID_PADDING);
    buffer[15] = 0x0b;
    buffer[7]  = 0x0a; // one of the 11 padding bytes is wrong
    CHECK(aes_pkcs7_unpad(buffer, 16, &unpadded) == AES_ERROR_INVALID_PADDING);
    CHECK(aes_pkcs7_unpad(buffer, 15, &unpadded) == AES_ERROR_INVALID_LENGTH);
    CHECK(aes_pkcs7_unpad(buffer, 0, &unpadded) == AES_ERROR_INVALID_LENGTH);

    // The buffer must have room for the padding.
    CHECK(aes_pkcs7_pad(buffer, 16, 31, &padded) == AES_ERROR_INVALID_LENGTH);
    CHECK(aes_pkcs7_pad(buffer, 16, 8, &padded) == AES_ERROR_INVALID_LENGTH);
}

/* ============================================================================
 * Chapter 14: CTR (SP 800-38A F.5.1 and F.5.5)
 * ========================================================================= */

static const char* const SP800_38A_COUNTER = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

static void check_ctr(const char* key_hex, const char* ciphertext_hex)
{
    aes_context_t ctx;
    uint8_t       counter[AES_BLOCK_SIZE];
    uint8_t       plaintext[MAX_MESSAGE];
    uint8_t       buffer[MAX_MESSAGE];
    size_t        len = from_hex(SP800_38A_PLAINTEXT, plaintext, sizeof(plaintext));
    from_hex(SP800_38A_COUNTER, counter, sizeof(counter));
    init_hex(&ctx, key_hex);

    CHECK(aes_ctr_crypt(&ctx, counter, plaintext, buffer, len) == AES_SUCCESS);
    CHECK(equals_hex(buffer, len, ciphertext_hex));
    CHECK(aes_ctr_crypt(&ctx, counter, buffer, buffer, len) == AES_SUCCESS); // decrypting is the same operation
    CHECK(memcmp(buffer, plaintext, len) == 0);

    // No padding: any length works, and a shorter message is a prefix of the longer one.
    uint8_t ciphertext[MAX_MESSAGE];
    CHECK(aes_ctr_crypt(&ctx, counter, plaintext, ciphertext, len) == AES_SUCCESS);
    CHECK(aes_ctr_crypt(&ctx, counter, plaintext, buffer, 37) == AES_SUCCESS);
    CHECK(memcmp(buffer, ciphertext, 37) == 0);
    aes_clear(&ctx);
}

static void test_ctr(void)
{
    check_ctr(SP800_38A_KEY_128, "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
                                 "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee");
    check_ctr(SP800_38A_KEY_256, "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
                                 "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6");

    aes_context_t ctx;
    init_hex(&ctx, SP800_38A_KEY_128);

    // The counter is one 128-bit number: ff...ff + 1 wraps around to 00...00.
    uint8_t all_ones[AES_BLOCK_SIZE];
    uint8_t zeros[2 * AES_BLOCK_SIZE] = {0};
    uint8_t keystream[2 * AES_BLOCK_SIZE];
    uint8_t expected[AES_BLOCK_SIZE];
    memset(all_ones, 0xff, sizeof(all_ones));
    CHECK(aes_ctr_crypt(&ctx, all_ones, zeros, keystream, sizeof(keystream)) == AES_SUCCESS);
    CHECK(aes_encrypt_block(&ctx, zeros, expected) == AES_SUCCESS);
    CHECK(memcmp(keystream + AES_BLOCK_SIZE, expected, AES_BLOCK_SIZE) == 0);

    // Reusing a counter: the XOR of two ciphertexts is the XOR of the two plaintexts.
    const uint8_t* p1 = (const uint8_t*)"attack at dawn!!";
    const uint8_t* p2 = (const uint8_t*)"retreat at noon!";
    uint8_t        c1[AES_BLOCK_SIZE];
    uint8_t        c2[AES_BLOCK_SIZE];
    CHECK(aes_ctr_crypt(&ctx, zeros, p1, c1, sizeof(c1)) == AES_SUCCESS);
    CHECK(aes_ctr_crypt(&ctx, zeros, p2, c2, sizeof(c2)) == AES_SUCCESS);
    for (size_t i = 0; i < AES_BLOCK_SIZE; i++)
        CHECK((c1[i] ^ c2[i]) == (p1[i] ^ p2[i]));

    CHECK(aes_ctr_crypt(&ctx, NULL, p1, c1, sizeof(c1)) == AES_ERROR_INVALID_ARGUMENT);
    CHECK(aes_ctr_crypt(&ctx, zeros, NULL, NULL, 0) == AES_SUCCESS);
    aes_clear(&ctx);
}

/* ============================================================================
 * Chapter 15: GCM (test cases from McGrew and Viega, "The Galois/Counter Mode
 * of Operation", also used by NIST's GCM validation)
 * ========================================================================= */

struct gcm_case
{
    const char* name;
    const char* key;
    const char* iv;
    const char* aad;
    const char* plaintext;
    const char* ciphertext;
    const char* tag;
};

static const char* const GCM_KEY       = "feffe9928665731c6d6a8f9467308308";
static const char* const GCM_IV        = "cafebabefacedbaddecaf888";
static const char* const GCM_AAD       = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
static const char* const GCM_PLAINTEXT = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                                         "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";

static const struct gcm_case GCM_CASES[] = {
    {"test case 1: nothing to encrypt", "00000000000000000000000000000000", "000000000000000000000000", "", "", "",
     "58e2fccefa7e3061367f1d57a4e7455a"},
    {"test case 2: one zero block", "00000000000000000000000000000000", "000000000000000000000000", "",
     "00000000000000000000000000000000", "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"},
    {"test case 4: associated data, 60 bytes", "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657b"
     "a"
     "637b39",
     "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973"
     "d"
     "58e091",
     "5bc94fbc3221a5db94fae95ae7121a47"},
    {"test case 6: 60-byte IV", "feffe9928665731c6d6a8f9467308308",
     "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a"
     "6"
     "37b39b",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657b"
     "a"
     "637b39",
     "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034"
     "c"
     "34aee5",
     "619cc5aefffe0bfa462af43c1699d050"},
    {"test case 16: AES-256", "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
     "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657b"
     "a"
     "637b39",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0ab"
     "c"
     "c9f662",
     "76fc6ece0f4e1768cddf8853bb2d551b"},
};

static void check_gcm_case(const struct gcm_case* tc)
{
    aes_context_t ctx;
    uint8_t       iv[64];
    uint8_t       aad[32];
    uint8_t       plaintext[MAX_MESSAGE];
    uint8_t       buffer[MAX_MESSAGE];
    uint8_t       tag[AES_GCM_TAG_SIZE];
    size_t        iv_len  = from_hex(tc->iv, iv, sizeof(iv));
    size_t        aad_len = from_hex(tc->aad, aad, sizeof(aad));
    size_t        len     = from_hex(tc->plaintext, plaintext, sizeof(plaintext));
    init_hex(&ctx, tc->key);

    CHECK(aes_gcm_encrypt(&ctx, iv, iv_len, aad, aad_len, plaintext, buffer, len, tag) == AES_SUCCESS);
    if (!equals_hex(buffer, len, tc->ciphertext) || !equals_hex(tag, sizeof(tag), tc->tag))
    {
        fprintf(stderr, "FAIL GCM %s\n", tc->name);
        failures++;
    }
    CHECK(aes_gcm_decrypt(&ctx, iv, iv_len, aad, aad_len, buffer, buffer, len, tag) == AES_SUCCESS); // in place
    CHECK(memcmp(buffer, plaintext, len) == 0);
    aes_clear(&ctx);
}

static void test_gcm(void)
{
    for (size_t i = 0; i < sizeof(GCM_CASES) / sizeof(GCM_CASES[0]); i++)
        check_gcm_case(&GCM_CASES[i]);

    // Any change to the ciphertext, the tag, the associated data or the IV is detected,
    // and then nothing is decrypted.
    aes_context_t ctx;
    uint8_t       iv[AES_GCM_IV_SIZE];
    uint8_t       aad[20];
    uint8_t       plaintext[60];
    uint8_t       ciphertext[60];
    uint8_t       output[60];
    uint8_t       tag[AES_GCM_TAG_SIZE];
    init_hex(&ctx, GCM_KEY);
    from_hex(GCM_IV, iv, sizeof(iv));
    from_hex(GCM_AAD, aad, sizeof(aad));
    from_hex(GCM_PLAINTEXT, plaintext, sizeof(plaintext));
    CHECK(aes_gcm_encrypt(&ctx, iv, sizeof(iv), aad, sizeof(aad), plaintext, ciphertext, sizeof(ciphertext), tag) ==
          AES_SUCCESS);

    memset(output, 0xaa, sizeof(output));
    ciphertext[59] ^= 0x01;
    CHECK(aes_gcm_decrypt(&ctx, iv, sizeof(iv), aad, sizeof(aad), ciphertext, output, sizeof(output), tag) ==
          AES_ERROR_AUTHENTICATION_FAILED);
    CHECK(output[0] == 0xaa && output[59] == 0xaa); // untouched
    ciphertext[59] ^= 0x01;

    tag[0] ^= 0x80;
    CHECK(aes_gcm_decrypt(&ctx, iv, sizeof(iv), aad, sizeof(aad), ciphertext, output, sizeof(output), tag) ==
          AES_ERROR_AUTHENTICATION_FAILED);
    tag[0] ^= 0x80;

    aad[0] ^= 0x01;
    CHECK(aes_gcm_decrypt(&ctx, iv, sizeof(iv), aad, sizeof(aad), ciphertext, output, sizeof(output), tag) ==
          AES_ERROR_AUTHENTICATION_FAILED);
    aad[0] ^= 0x01;

    iv[11] ^= 0x01;
    CHECK(aes_gcm_decrypt(&ctx, iv, sizeof(iv), aad, sizeof(aad), ciphertext, output, sizeof(output), tag) ==
          AES_ERROR_AUTHENTICATION_FAILED);
    iv[11] ^= 0x01;

    CHECK(aes_gcm_decrypt(&ctx, iv, sizeof(iv), aad, sizeof(aad), ciphertext, output, sizeof(output), tag) ==
          AES_SUCCESS);
    CHECK(memcmp(output, plaintext, sizeof(output)) == 0);

    CHECK(aes_gcm_encrypt(&ctx, iv, 0, NULL, 0, plaintext, ciphertext, 16, tag) == AES_ERROR_INVALID_LENGTH);
    CHECK(aes_gcm_encrypt(&ctx, iv, sizeof(iv), NULL, 1, plaintext, ciphertext, 16, tag) == AES_ERROR_INVALID_ARGUMENT);
    CHECK(aes_gcm_encrypt(&ctx, iv, sizeof(iv), NULL, 0, plaintext, ciphertext, 16, NULL) ==
          AES_ERROR_INVALID_ARGUMENT);
    aes_clear(&ctx);
}

int main(void)
{
    test_key_context();
    test_ecb();
    test_cbc();
    test_pkcs7_padding();
    test_ctr();
    test_gcm();

    if (failures > 0)
    {
        fprintf(stderr, "%d check(s) failed.\n", failures);
        return 1;
    }
    printf("All mode tests passed.\n");
    return 0;
}
