/**
 * @file test_constant_time.c
 * @brief Checks the constant-time functions of chapter 16 against the readable ones.
 *
 * @details There are only 256 bytes and 65 536 pairs of bytes, so every input is
 * tested. Run all the other tests in the "constant-time" CMake preset to check
 * that the whole cipher still matches FIPS-197 when it uses these functions.
 */

#include "aes_internal.h"
#include <stdio.h>

int main(void)
{
    int failures = 0;

    for (unsigned a = 0; a < 256; a++)
    {
        const uint8_t x = (uint8_t)a;
        failures += ct_xtime(x) != gf_xtime(x);
        failures += ct_inv(x) != gf_inv(x);
        failures += ct_sbox(x) != aes_sbox[x];
        failures += ct_inv_sbox(x) != aes_inv_sbox[x];
        failures += sbox_value(x) != aes_sbox[x];
        failures += inv_sbox_value(x) != aes_inv_sbox[x];
        for (unsigned b = 0; b < 256; b++)
            failures += ct_mul(x, (uint8_t)b) != gf_mul(x, (uint8_t)b);
    }

    if (failures > 0)
    {
        fprintf(stderr, "%d constant-time result(s) differ from the tables.\n", failures);
        return 1;
    }
    printf("All constant-time tests passed.\n");
    return 0;
}
