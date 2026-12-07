/**
 * @file gf256.c
 * @brief Arithmetic in the finite field GF(2^8) used by AES.
 *
 * @details Read docs/04-finite-field-math.md alongside this file.
 *
 * A byte b7 b6 ... b0 is treated as the polynomial
 *     b7*x^7 + b6*x^6 + ... + b1*x + b0
 * whose coefficients are bits (0 or 1). Products are reduced modulo the
 * irreducible polynomial m(x) = x^8 + x^4 + x^3 + x + 1 (0x11B).
 */

#include "aes_internal.h"

/** Low 8 bits of m(x) = x^8 + x^4 + x^3 + x + 1. The x^8 term is the bit shifted out. */
#define GF_REDUCTION 0x1B

#define BITS_PER_BYTE 8

uint8_t gf_add(uint8_t a, uint8_t b)
{
    // Adding polynomials with coefficients mod 2 means 1 + 1 = 0: exactly XOR.
    return a ^ b;
}

uint8_t gf_xtime(uint8_t a)
{
    // Multiplying by x shifts every coefficient up one position. If the x^7
    // coefficient was set, the result has an x^8 term and must be reduced
    // by subtracting (= XORing) m(x).
    uint8_t shifted = (uint8_t)(a << 1);
    return (a & 0x80) ? (uint8_t)(shifted ^ GF_REDUCTION) : shifted;
}

uint8_t gf_mul(uint8_t a, uint8_t b)
{
    // "Russian peasant" multiplication: for every bit i set in b, add a * x^i.
    // a is multiplied by x once per iteration, so it always holds a * x^i.
    uint8_t product = 0;
    for (int i = 0; i < BITS_PER_BYTE; i++)
    {
        if (b & 1)
            product ^= a;
        a = gf_xtime(a);
        b >>= 1;
    }
    return product;
}

uint8_t gf_inv(uint8_t a)
{
    // The non-zero elements form a group of 255 elements, so a^255 = 1 and
    // therefore a^254 = a^-1. Computed with square-and-multiply.
    // For a = 0 this naturally returns 0, which is what AES requires.
    uint8_t  result   = 1;
    uint8_t  base     = a;
    unsigned exponent = 254;
    while (exponent)
    {
        if (exponent & 1)
            result = gf_mul(result, base);
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    return result;
}
