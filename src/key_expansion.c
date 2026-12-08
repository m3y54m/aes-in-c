/**
 * @file key_expansion.c
 * @brief The AES key schedule (KeyExpansion).
 *
 * @details Read docs/09-key-expansion.md alongside this file.
 *
 * The cipher key (Nk words) is stretched into Nb * (Nr + 1) words, enough for
 * one 4-word round key before the first round and one after every round.
 *
 *   Key size | Nk (words) | Nr (rounds) | Expanded key
 *   ---------+------------+-------------+--------------------------
 *   128 bit  |     4      |     10      | 44 words = 176 bytes
 *   192 bit  |     6      |     12      | 52 words = 208 bytes
 *   256 bit  |     8      |     14      | 60 words = 240 bytes
 */

#include "aes_internal.h"
#include <string.h>

size_t aes_num_rounds(aes_key_size_t key_size)
{
    switch (key_size)
    {
        case AES_KEY_SIZE_128:
            return 10;
        case AES_KEY_SIZE_192:
            return 12;
        case AES_KEY_SIZE_256:
            return 14;
        default:
            return 0;
    }
}

void rot_word(uint8_t word[AES_WORD_SIZE])
{
    uint8_t first = word[0];
    word[0]       = word[1];
    word[1]       = word[2];
    word[2]       = word[3];
    word[3]       = first;
}

void sub_word(uint8_t word[AES_WORD_SIZE])
{
    for (int i = 0; i < AES_WORD_SIZE; i++)
        word[i] = sbox_value(word[i]);
}

void aes_expand_key(uint8_t* expanded_key, const uint8_t* key, aes_key_size_t key_size, size_t expanded_key_size)
{
    const size_t nk          = (size_t)key_size / AES_WORD_SIZE;
    const size_t total_words = expanded_key_size / AES_WORD_SIZE;
    uint8_t*     w           = expanded_key; // word i is w[4*i .. 4*i+3]

    // Rcon starts at {01} and is multiplied by x ({02}) in GF(2^8) every time
    // it is used: 01, 02, 04, 08, 10, 20, 40, 80, 1b, 36, ...
    uint8_t rcon = 0x01;

    // The first Nk words are the cipher key itself.
    memcpy(w, key, (size_t)key_size);

    for (size_t i = nk; i < total_words; i++)
    {
        uint8_t temp[AES_WORD_SIZE];
        memcpy(temp, &w[(i - 1) * AES_WORD_SIZE], AES_WORD_SIZE);

        if (i % nk == 0)
        {
            // First word of every Nk-word group: temp = SubWord(RotWord(temp)) ^ Rcon
            rot_word(temp);
            sub_word(temp);
            temp[0] ^= rcon;
            rcon = gf_xtime(rcon);
        }
        else if (nk > 6 && i % nk == 4)
        {
            // AES-256 only: an extra SubWord in the middle of each 8-word group.
            sub_word(temp);
        }

        // w[i] = w[i - Nk] ^ temp
        for (size_t b = 0; b < AES_WORD_SIZE; b++)
            w[(i * AES_WORD_SIZE) + b] = w[((i - nk) * AES_WORD_SIZE) + b] ^ temp[b];
    }
}
