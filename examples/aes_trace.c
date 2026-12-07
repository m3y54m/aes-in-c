/**
 * @file aes_trace.c
 * @brief Encrypts one block and prints the state after every single step.
 *
 * @details This is a learning tool: it runs the exact same steps as the cipher
 * in src/aes.c, but prints the 4x4 state in between so you can follow every
 * byte. With no arguments it reproduces the worked example of FIPS-197
 * Appendix B, so you can compare its output line by line with the standard.
 *
 * Usage:
 *   aes_trace                       (FIPS-197 Appendix B example)
 *   aes_trace KEY_HEX               (plaintext defaults to the FIPS-197 one)
 *   aes_trace KEY_HEX PLAINTEXT_HEX
 *
 * KEY_HEX is 32, 48 or 64 hex digits (AES-128/192/256), PLAINTEXT_HEX is 32.
 */

#include "aes.h"
#include "aes_internal.h"
#include <stdio.h>
#include <string.h>

#define GRID_WIDTH 17

static const char* const DEFAULT_KEY       = "2b7e151628aed2a6abf7158809cf4f3c";
static const char* const DEFAULT_PLAINTEXT = "3243f6a8885a308d313198a2e0370734";

/** @brief Returns the value (0-15) of one hex digit, or -1 if it is not a hex digit. */
static int hex_digit_value(char ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

/** @brief Parses a hex string into bytes. Returns the number of bytes, or 0 on error. */
static size_t parse_hex(const char* hex, uint8_t* out, size_t max_len)
{
    size_t digits = strlen(hex);
    if (digits == 0 || digits % 2 != 0 || digits / 2 > max_len)
        return 0;

    for (size_t i = 0; i < digits / 2; i++)
    {
        int high = hex_digit_value(hex[2 * i]);
        int low  = hex_digit_value(hex[(2 * i) + 1]);
        if (high < 0 || low < 0)
            return 0;
        out[i] = (uint8_t)((high << 4) | low);
    }
    return digits / 2;
}

static void print_hex_line(const char* label, const uint8_t* data, size_t len)
{
    printf("%-12s", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x", data[i]);
    printf("\n");
}

/** @brief Prints several labelled 4x4 states side by side. */
static void print_states(const char* const labels[], aes_state_t* const states[], int count)
{
    printf("  ");
    for (int i = 0; i < count; i++)
        printf("%-*s", i < count - 1 ? GRID_WIDTH : 0, labels[i]);
    printf("\n");

    for (int r = 0; r < AES_STATE_DIM; r++)
    {
        printf("  ");
        for (int i = 0; i < count; i++)
        {
            printf("%s%02x %02x %02x %02x", i > 0 ? "      " : "", (*states[i])[r][0], (*states[i])[r][1],
                   (*states[i])[r][2], (*states[i])[r][3]);
        }
        printf("\n");
    }
    printf("\n");
}

static void print_key_schedule(const uint8_t* expanded_key, size_t num_rounds)
{
    printf("Key schedule (round key i = words w[4i] .. w[4i+3]):\n");
    for (size_t round = 0; round <= num_rounds; round++)
    {
        printf("  round %2zu:", round);
        for (size_t word = 0; word < AES_WORD_SIZE; word++)
        {
            size_t index = (round * AES_WORD_SIZE) + word;
            printf("  w[%2zu] = ", index);
            for (size_t b = 0; b < AES_WORD_SIZE; b++)
                printf("%02x", expanded_key[(index * AES_WORD_SIZE) + b]);
        }
        printf("\n");
    }
    printf("\n");
}

/** @brief Maps a key length in bytes to its aes_key_size_t. Returns 0 if the length is not 16, 24 or 32. */
static int key_size_from_length(size_t length, aes_key_size_t* key_size)
{
    switch (length)
    {
        case 16:
            *key_size = AES_KEY_SIZE_128;
            return 1;
        case 24:
            *key_size = AES_KEY_SIZE_192;
            return 1;
        case 32:
            *key_size = AES_KEY_SIZE_256;
            return 1;
        default:
            return 0;
    }
}

int main(int argc, char* argv[])
{
    const char* key_hex       = argc > 1 ? argv[1] : DEFAULT_KEY;
    const char* plaintext_hex = argc > 2 ? argv[2] : DEFAULT_PLAINTEXT;

    uint8_t key[AES_KEY_SIZE_256];
    uint8_t plaintext[AES_BLOCK_SIZE];

    aes_key_size_t key_size = AES_KEY_SIZE_128;
    size_t         key_len  = parse_hex(key_hex, key, sizeof(key));
    if (!key_size_from_length(key_len, &key_size) ||
        parse_hex(plaintext_hex, plaintext, sizeof(plaintext)) != AES_BLOCK_SIZE)
    {
        fprintf(stderr, "Usage: %s [KEY_HEX [PLAINTEXT_HEX]]\n", argv[0]);
        fprintf(stderr, "  KEY_HEX:       32, 48 or 64 hex digits (AES-128, AES-192, AES-256)\n");
        fprintf(stderr, "  PLAINTEXT_HEX: 32 hex digits (one 16-byte block)\n");
        return 1;
    }
    size_t num_rounds = aes_num_rounds(key_size);

    printf("AES-%zu: Nk = %zu words, Nr = %zu rounds\n", key_len * 8, key_len / AES_WORD_SIZE, num_rounds);
    print_hex_line("Key:", key, key_len);
    print_hex_line("Plaintext:", plaintext, AES_BLOCK_SIZE);
    printf("\n");

    uint8_t expanded_key[AES_MAX_EXPANDED_KEY_SIZE];
    aes_expand_key(expanded_key, key, key_size, AES_BLOCK_SIZE * (num_rounds + 1));
    print_key_schedule(expanded_key, num_rounds);

    printf("Each box below is the 4x4 state. Bytes fill it column by column.\n\n");

    aes_state_t state;
    aes_state_t round_key;
    aes_state_t start;
    aes_state_t after_sub;
    aes_state_t after_shift;
    aes_state_t after_mix;

    state_from_bytes(&state, plaintext);
    state_from_bytes(&round_key, expanded_key);
    memcpy(&start, &state, sizeof(state));
    add_round_key(&state, expanded_key);
    {
        const char* const  labels[] = {"Input", "Round key 0", "After AddRoundKey"};
        aes_state_t* const states[] = {&start, &round_key, &state};
        printf("Round 0 (initial AddRoundKey)\n");
        print_states(labels, states, 3);
    }

    for (size_t round = 1; round <= num_rounds; round++)
    {
        const int      is_final = (round == num_rounds);
        const uint8_t* rk       = expanded_key + (AES_BLOCK_SIZE * round);

        memcpy(&start, &state, sizeof(state));
        sub_bytes(&state);
        memcpy(&after_sub, &state, sizeof(state));
        shift_rows(&state);
        memcpy(&after_shift, &state, sizeof(state));
        if (!is_final)
        {
            mix_columns(&state);
            memcpy(&after_mix, &state, sizeof(state));
        }
        add_round_key(&state, rk);
        state_from_bytes(&round_key, rk);

        if (is_final)
        {
            const char* const  labels[] = {"Start of round", "After SubBytes", "After ShiftRows", "Round key"};
            aes_state_t* const states[] = {&start, &after_sub, &after_shift, &round_key};
            printf("Round %zu (final round: no MixColumns)\n", round);
            print_states(labels, states, 4);
        }
        else
        {
            const char* const  labels[] = {"Start of round", "After SubBytes", "After ShiftRows", "After MixColumns",
                                           "Round key"};
            aes_state_t* const states[] = {&start, &after_sub, &after_shift, &after_mix, &round_key};
            printf("Round %zu\n", round);
            print_states(labels, states, 5);
        }
    }

    uint8_t ciphertext[AES_BLOCK_SIZE];
    state_to_bytes(&state, ciphertext);
    {
        const char* const  labels[] = {"Output"};
        aes_state_t* const states[] = {&state};
        print_states(labels, states, 1);
    }
    print_hex_line("Ciphertext:", ciphertext, AES_BLOCK_SIZE);

    // Cross-check the step-by-step result against the library functions.
    uint8_t library_ciphertext[AES_BLOCK_SIZE];
    uint8_t decrypted[AES_BLOCK_SIZE];
    if (aes_encrypt(plaintext, library_ciphertext, key, key_size) != AES_SUCCESS ||
        aes_decrypt(ciphertext, decrypted, key, key_size) != AES_SUCCESS)
        return 1;
    print_hex_line("Decrypted:", decrypted, AES_BLOCK_SIZE);

    int ok = memcmp(ciphertext, library_ciphertext, AES_BLOCK_SIZE) == 0 &&
             memcmp(decrypted, plaintext, AES_BLOCK_SIZE) == 0;
    printf("\n%s\n", ok ? "OK: matches aes_encrypt(), and aes_decrypt() recovers the plaintext."
                        : "MISMATCH: the trace does not agree with the library!");
    return ok ? 0 : 1;
}
