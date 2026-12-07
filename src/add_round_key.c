/**
 * @file add_round_key.c
 * @brief The AddRoundKey step.
 *
 * @details Read docs/08-addroundkey.md alongside this file.
 *
 * The round key is 16 bytes = four 4-byte words, and word c is XORed into
 * column c of the state. Because x ^ k ^ k == x, this step is its own inverse.
 */

#include "aes_internal.h"

void add_round_key(aes_state_t* state, const uint8_t round_key[AES_BLOCK_SIZE])
{
    for (int c = 0; c < AES_STATE_DIM; c++)
        for (int r = 0; r < AES_STATE_DIM; r++)
            (*state)[r][c] ^= round_key[(c * AES_STATE_DIM) + r];
}
