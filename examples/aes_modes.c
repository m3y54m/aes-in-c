/**
 * @file aes_modes.c
 * @brief Small demonstrations of the modes of operation, used by the course.
 *
 * @details Each command shows one idea from docs/12-modes-and-ecb.md onwards,
 * using the course's key "Thats my Kung Fu":
 *
 *   aes_modes ecb    equal plaintext blocks give equal ciphertext blocks
 *   aes_modes cbc    CBC hides equal blocks, PKCS#7 padding, and what one changed bit does
 *   aes_modes ctr    no padding, why a nonce must never repeat, and flipping bits
 *   aes_modes gcm    the tag catches every change to the message or its header
 *
 * Run without arguments to see every demonstration.
 */

#include "aes.h"
#include <stdio.h>
#include <string.h>

static const uint8_t KEY[16] = {'T', 'h', 'a', 't', 's', ' ', 'm', 'y', ' ', 'K', 'u', 'n', 'g', ' ', 'F', 'u'};

static void print_hex(const char* label, const uint8_t* data, size_t len)
{
    printf("  %-16s", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x%s", data[i], (i % 16 == 15 && i + 1 < len) ? " " : "");
    printf("\n");
}

/** @brief Prints a message as 16-character blocks, e.g. "YELLOW SUBMARINE". */
static void print_text_blocks(const char* label, const uint8_t* data, size_t len)
{
    printf("  %-16s", label);
    for (size_t i = 0; i < len; i++)
        printf("%s%c", (i % 16 == 0 && i > 0) ? " | " : "", (data[i] >= 32 && data[i] < 127) ? data[i] : '.');
    printf("\n");
}

static int demo_ecb(const aes_context_t* ctx)
{
    const char* message = "YELLOW SUBMARINEYELLOW SUBMARINE";
    uint8_t     ciphertext[32];

    printf("ECB: every block is encrypted on its own (chapter 12)\n");
    if (aes_ecb_encrypt(ctx, (const uint8_t*)message, ciphertext, sizeof(ciphertext)) != AES_SUCCESS)
        return 1;
    print_text_blocks("plaintext:", (const uint8_t*)message, sizeof(ciphertext));
    print_hex("block 1:", ciphertext, 16);
    print_hex("block 2:", ciphertext + 16, 16);
    printf("  -> equal plaintext blocks give equal ciphertext blocks: %s\n\n",
           memcmp(ciphertext, ciphertext + 16, 16) == 0 ? "yes" : "no");
    return 0;
}

/** The IV used by the demonstrations. A real program uses a new random IV for every message. */
static const uint8_t DEMO_IV[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

static int demo_cbc(const aes_context_t* ctx)
{
    const char* repeated = "YELLOW SUBMARINEYELLOW SUBMARINE";
    uint8_t     ciphertext[48];
    uint8_t     decrypted[48];

    printf("CBC: every block is mixed with the previous ciphertext block (chapter 13)\n");
    if (aes_cbc_encrypt(ctx, DEMO_IV, (const uint8_t*)repeated, ciphertext, 32) != AES_SUCCESS)
        return 1;
    print_text_blocks("plaintext:", (const uint8_t*)repeated, 32);
    print_hex("block 1:", ciphertext, 16);
    print_hex("block 2:", ciphertext + 16, 16);
    printf("  -> equal plaintext blocks give equal ciphertext blocks: %s\n\n",
           memcmp(ciphertext, ciphertext + 16, 16) == 0 ? "yes" : "no");

    // Padding: "Two One Nine Two!" is 17 bytes, one more than a block.
    uint8_t padded[48]      = "Two One Nine Two!"; // the rest of the buffer is room for padding
    size_t  length          = strlen((const char*)padded);
    size_t  padded_length   = 0;
    size_t  unpadded_length = 0;
    if (aes_pkcs7_pad(padded, length, sizeof(padded), &padded_length) != AES_SUCCESS)
        return 1;
    printf("PKCS#7 padding: %zu bytes become %zu bytes\n", length, padded_length);
    print_hex("padded:", padded, padded_length);
    if (aes_cbc_encrypt(ctx, DEMO_IV, padded, ciphertext, padded_length) != AES_SUCCESS ||
        aes_cbc_decrypt(ctx, DEMO_IV, ciphertext, decrypted, padded_length) != AES_SUCCESS ||
        aes_pkcs7_unpad(decrypted, padded_length, &unpadded_length) != AES_SUCCESS)
        return 1;
    print_hex("ciphertext:", ciphertext, padded_length);
    printf("  -> decrypted and unpadded: \"%.*s\"\n\n", (int)unpadded_length, (const char*)decrypted);

    // What one changed ciphertext bit does: the attacker flips bit 3 of byte 10 of C1.
    const char* payment = "Pay to: Bob HallAmount:  $100.00";
    if (aes_cbc_encrypt(ctx, DEMO_IV, (const uint8_t*)payment, ciphertext, 32) != AES_SUCCESS)
        return 1;
    ciphertext[10] ^= 0x08; // '1' = 0x31 and '9' = 0x39 differ only in this bit
    if (aes_cbc_decrypt(ctx, DEMO_IV, ciphertext, decrypted, 32) != AES_SUCCESS)
        return 1;
    printf("Flipping one bit of the first ciphertext block:\n");
    print_text_blocks("sent:", (const uint8_t*)payment, 32);
    print_text_blocks("received:", decrypted, 32);
    printf("  -> block 1 is garbled, and block 2 changed exactly where the attacker wanted\n\n");
    return 0;
}

/** @brief XORs two byte strings: out = a XOR b. */
static void xor_bytes(const uint8_t* a, const uint8_t* b, uint8_t* out, size_t len)
{
    for (size_t i = 0; i < len; i++)
        out[i] = a[i] ^ b[i];
}

static int demo_ctr(const aes_context_t* ctx)
{
    // Counter block = 8-byte nonce followed by an 8-byte block counter starting at 0.
    const uint8_t counter[16] = {0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0, 0, 0, 0, 0, 0, 0, 0};

    printf("CTR: AES encrypts a counter, and the result is XORed with the message (chapter 14)\n");
    print_hex("counter block:", counter, 16);

    const char* short_message = "Attack at dawn!";
    uint8_t     ciphertext[32];
    uint8_t     decrypted[32];
    size_t      length = strlen(short_message);
    if (aes_ctr_crypt(ctx, counter, (const uint8_t*)short_message, ciphertext, length) != AES_SUCCESS ||
        aes_ctr_crypt(ctx, counter, ciphertext, decrypted, length) != AES_SUCCESS)
        return 1;
    print_text_blocks("plaintext:", (const uint8_t*)short_message, length);
    print_hex("ciphertext:", ciphertext, length);
    printf("  -> %zu bytes in, %zu bytes out: no padding. Decrypted: \"%.*s\"\n\n", length, length, (int)length,
           (const char*)decrypted);

    // Reusing the counter block for a second message.
    const uint8_t* known  = (const uint8_t*)"PAY BOB $100.00.";
    const uint8_t* secret = (const uint8_t*)"The code is 4711";
    uint8_t        c1[16];
    uint8_t        c2[16];
    uint8_t        mixed[16];
    uint8_t        recovered[16];
    if (aes_ctr_crypt(ctx, counter, known, c1, 16) != AES_SUCCESS ||
        aes_ctr_crypt(ctx, counter, secret, c2, 16) != AES_SUCCESS)
        return 1;
    xor_bytes(c1, c2, mixed, 16);
    xor_bytes(mixed, known, recovered, 16);
    printf("Two messages encrypted with the SAME counter block:\n");
    print_hex("C1:", c1, 16);
    print_hex("C2:", c2, 16);
    print_hex("C1 xor C2:", mixed, 16);
    print_text_blocks("C1^C2^P1 = P2:", recovered, 16);
    printf("  -> the keystream cancels out: whoever knows P1 reads P2 without the key\n\n");

    // Flipping bits: the same bit flips in the plaintext, and nothing else changes.
    const char* payment = "Pay to: Bob HallAmount:  $100.00";
    if (aes_ctr_crypt(ctx, counter, (const uint8_t*)payment, ciphertext, 32) != AES_SUCCESS)
        return 1;
    ciphertext[26] ^= 0x08; // '1' = 0x31 and '9' = 0x39 differ only in this bit
    if (aes_ctr_crypt(ctx, counter, ciphertext, decrypted, 32) != AES_SUCCESS)
        return 1;
    printf("Flipping one ciphertext bit:\n");
    print_text_blocks("sent:", (const uint8_t*)payment, 32);
    print_text_blocks("received:", decrypted, 32);
    printf("  -> unlike CBC, nothing is garbled: the change is invisible\n\n");
    return 0;
}

/** @brief Tries to decrypt a GCM message and prints what happened. */
static void try_gcm_decrypt(const aes_context_t* ctx, const char* label, const uint8_t* iv, const uint8_t* aad,
                            size_t aad_length, const uint8_t* ciphertext, size_t length, const uint8_t* tag)
{
    uint8_t     plaintext[64] = {0};
    aes_error_t err = aes_gcm_decrypt(ctx, iv, AES_GCM_IV_SIZE, aad, aad_length, ciphertext, plaintext, length, tag);
    if (err == AES_SUCCESS)
        printf("  %-16s\"%.*s\"\n", label, (int)length, (const char*)plaintext);
    else
        printf("  %-16s%s\n", label, aes_error_to_string(err));
}

static int demo_gcm(const aes_context_t* ctx)
{
    const uint8_t iv[AES_GCM_IV_SIZE] = {0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88};
    uint8_t       aad[]               = "invoice #42"; // sent in the clear, but protected by the tag
    const size_t  aad_length          = sizeof(aad) - 1;
    const char*   payment             = "Pay to: Bob HallAmount:  $100.00";
    uint8_t       ciphertext[32];
    uint8_t       tag[AES_GCM_TAG_SIZE];

    printf("GCM: CTR encryption plus a tag that detects any change (chapter 15)\n");
    if (aes_gcm_encrypt(ctx, iv, sizeof(iv), aad, aad_length, (const uint8_t*)payment, ciphertext, 32, tag) !=
        AES_SUCCESS)
        return 1;
    print_hex("IV:", iv, sizeof(iv));
    printf("  %-16s\"%s\" (associated data, not encrypted)\n", "header:", (const char*)aad);
    print_text_blocks("plaintext:", (const uint8_t*)payment, 32);
    print_hex("ciphertext:", ciphertext, 32);
    print_hex("tag:", tag, sizeof(tag));
    printf("\n");

    printf("Decrypting what arrives:\n");
    try_gcm_decrypt(ctx, "unchanged:", iv, aad, aad_length, ciphertext, 32, tag);
    ciphertext[26] ^= 0x08; // the $100 -> $900 attack from chapters 13 and 14
    try_gcm_decrypt(ctx, "$100 -> $900:", iv, aad, aad_length, ciphertext, 32, tag);
    ciphertext[26] ^= 0x08;
    aad[10] = '3'; // "invoice #43"
    try_gcm_decrypt(ctx, "other header:", iv, aad, aad_length, ciphertext, 32, tag);
    printf("  -> a changed message is rejected before anything is decrypted\n\n");
    return 0;
}

struct demo
{
    const char* name;
    int (*run)(const aes_context_t* ctx);
};

static const struct demo DEMOS[] = {
    {"ecb", demo_ecb},
    {"cbc", demo_cbc},
    {"ctr", demo_ctr},
    {"gcm", demo_gcm},
};

// The standard signature of main, even though argv is only read.
// cppcheck-suppress constParameter
int main(int argc, char* argv[])
{
    aes_context_t ctx;
    if (aes_init(&ctx, KEY, AES_KEY_SIZE_128) != AES_SUCCESS)
        return 1;

    int status = 0;
    int found  = 0;
    for (size_t i = 0; i < sizeof(DEMOS) / sizeof(DEMOS[0]); i++)
    {
        if (argc < 2 || strcmp(argv[1], DEMOS[i].name) == 0)
        {
            found = 1;
            status |= DEMOS[i].run(&ctx);
        }
    }
    aes_clear(&ctx);

    if (!found)
    {
        fprintf(stderr, "Usage: %s [", argv[0]);
        for (size_t i = 0; i < sizeof(DEMOS) / sizeof(DEMOS[0]); i++)
            fprintf(stderr, "%s%s", i ? "|" : "", DEMOS[i].name);
        fprintf(stderr, "]\n");
        return 1;
    }
    return status;
}
