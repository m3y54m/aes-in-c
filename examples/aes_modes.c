/**
 * @file aes_modes.c
 * @brief Small demonstrations of the modes of operation, used by the course.
 *
 * @details Each command shows one idea from docs/12-modes-and-ecb.md onwards,
 * using the course's key "Thats my Kung Fu":
 *
 *   aes_modes ecb    equal plaintext blocks give equal ciphertext blocks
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

struct demo
{
    const char* name;
    int (*run)(const aes_context_t* ctx);
};

static const struct demo DEMOS[] = {
    {"ecb", demo_ecb},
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
