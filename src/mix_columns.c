/**
 * @file mix_columns.c
 * @brief The MixColumns step.
 *
 * @details Read docs/07-mixcolumns.md alongside this file.
 *
 * Each column of the state is treated as a vector of four GF(2^8) elements and
 * multiplied by a fixed 4x4 matrix. "+" is XOR and "*" is gf_mul().
 */

#include "aes_internal.h"

/** The MixColumns matrix (FIPS-197, equation 5.6). */
static const uint8_t MIX_MATRIX[AES_STATE_DIM][AES_STATE_DIM] = {
    {0x02, 0x03, 0x01, 0x01},
    {0x01, 0x02, 0x03, 0x01},
    {0x01, 0x01, 0x02, 0x03},
    {0x03, 0x01, 0x01, 0x02},
};

/** The InvMixColumns matrix: the inverse of MIX_MATRIX in GF(2^8) (FIPS-197, equation 5.10). */
static const uint8_t INV_MIX_MATRIX[AES_STATE_DIM][AES_STATE_DIM] = {
    {0x0e, 0x0b, 0x0d, 0x09},
    {0x09, 0x0e, 0x0b, 0x0d},
    {0x0d, 0x09, 0x0e, 0x0b},
    {0x0b, 0x0d, 0x09, 0x0e},
};

/** @brief Multiplication in GF(2^8): gf_mul(), or its constant-time twin (chapter 16). */
static uint8_t field_mul(uint8_t a, uint8_t b)
{
#ifdef AES_CONSTANT_TIME
    return ct_mul(a, b);
#else
    return gf_mul(a, b);
#endif
}

/** @brief Replaces every column of the state with (matrix x column). */
static void multiply_each_column(aes_state_t* state, const uint8_t matrix[AES_STATE_DIM][AES_STATE_DIM])
{
    for (int c = 0; c < AES_STATE_DIM; c++)
    {
        uint8_t column[AES_STATE_DIM];
        for (int r = 0; r < AES_STATE_DIM; r++)
            column[r] = (*state)[r][c];

        for (int r = 0; r < AES_STATE_DIM; r++)
        {
            uint8_t sum = 0;
            for (int k = 0; k < AES_STATE_DIM; k++)
                sum = gf_add(sum, field_mul(matrix[r][k], column[k]));
            (*state)[r][c] = sum;
        }
    }
}

void mix_columns(aes_state_t* state)
{
    multiply_each_column(state, MIX_MATRIX);
}

void inv_mix_columns(aes_state_t* state)
{
    multiply_each_column(state, INV_MIX_MATRIX);
}
