/**
 * @file shift_rows.c
 * @brief The ShiftRows step.
 *
 * @details Read docs/06-shiftrows.md alongside this file.
 *
 * Row r of the state is rotated r positions to the left:
 *
 *   row 0:  s00 s01 s02 s03      s00 s01 s02 s03   (not moved)
 *   row 1:  s10 s11 s12 s13  ->  s11 s12 s13 s10   (1 to the left)
 *   row 2:  s20 s21 s22 s23      s22 s23 s20 s21   (2 to the left)
 *   row 3:  s30 s31 s32 s33      s33 s30 s31 s32   (3 to the left)
 */

#include "aes_internal.h"

void shift_rows(aes_state_t* state)
{
    for (int r = 1; r < AES_STATE_DIM; r++)
    {
        uint8_t shifted[AES_STATE_DIM];
        for (int c = 0; c < AES_STATE_DIM; c++)
            shifted[c] = (*state)[r][(c + r) % AES_STATE_DIM];
        for (int c = 0; c < AES_STATE_DIM; c++)
            (*state)[r][c] = shifted[c];
    }
}

void inv_shift_rows(aes_state_t* state)
{
    // Undo the rotation: rotate row r by r positions to the RIGHT.
    for (int r = 1; r < AES_STATE_DIM; r++)
    {
        uint8_t shifted[AES_STATE_DIM];
        for (int c = 0; c < AES_STATE_DIM; c++)
            shifted[(c + r) % AES_STATE_DIM] = (*state)[r][c];
        for (int c = 0; c < AES_STATE_DIM; c++)
            (*state)[r][c] = shifted[c];
    }
}
