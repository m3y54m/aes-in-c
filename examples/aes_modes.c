/**
 * @file aes_modes.c
 * @brief Small demonstrations of the modes of operation, used by the course.
 *
 * @details Each command shows one idea from docs/12-modes-and-ecb.md onwards,
 * using the course's key "Thats my Kung Fu":
 *
 *   aes_modes ecb    equal plaintext blocks give equal ciphertext blocks
 *   aes_modes cbc    CBC hides equal blocks, PKCS#7 padding, and what one changed bit does
 *
 * Run without arguments to see every demonstration.
 */

#include "aes.h"
#include <stdio.h>
#include <string.h>

static const uint8_t KEY[16] = {'T', 'h', 'a', 't', 's', ' ', 'm', 'y', ' ', 'K', 'u', 'n', 'g', ' ', 'F', 'u'};

static void print_hex(const char* label, const uint8_t* data, size_t len)
{
    printf("  %-14s", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x%s", data[i], (i % 16 == 15 && i + 1 < len) ? " " : "");
    printf("\n");
}

/** @brief Prints a message as 16-character blocks, e.g. "YELLOW SUBMARINE". */
static void print_text_blocks(const char* label, const uint8_t* data, size_t len)
{
    printf("  %-14s", label);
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

struct demo
{
    const char* name;
    int (*run)(const aes_context_t* ctx);
};

static const struct demo DEMOS[] = {
    {"ecb", demo_ecb},
    {"cbc", demo_cbc},
};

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
