/**
 * @file constant_time.c
 * @brief The S-box and GF(2^8) multiplication without secret-dependent table lookups or branches.
 *
 * @details Read docs/16-constant-time.md alongside this file.
 *
 * The readable versions in gf256.c and sub_bytes.c leak information through
 * timing: gf_mul() takes an "if" whose outcome depends on the data, and the
 * S-box is a table whose memory address depends on the data. The functions
 * here compute the same values with a fixed sequence of instructions:
 *
 *   - an "if (bit) x ^= y" becomes "x ^= y & mask", where the mask is 0x00 or 0xff;
 *   - the S-box is computed as inverse-then-affine (chapter 5) every time,
 *     instead of being looked up.
 *
 * Build with -DAES_CONSTANT_TIME=ON (CMake preset "constant-time") to make the
 * cipher use them. They are much slower than the table, and C gives no hard
 * guarantee that the compiler keeps them branch-free (see the chapter).
 */

#include "aes_internal.h"

/** Low 8 bits of m(x) = x^8 + x^4 + x^3 + x + 1, as in gf256.c. */
#define GF_REDUCTION 0x1B

#define BITS_PER_BYTE 8

/** @brief Returns 0xff if bit 0 of `bit` is set, else 0x00, without branching. */
static uint8_t mask_from_bit(uint8_t bit)
{
    return (uint8_t)(0U - (bit & 1U));
}

uint8_t ct_xtime(uint8_t a)
{
    // gf_xtime() asks "was the top bit set?" with ?:. Here the top bit becomes a mask instead.
    return (uint8_t)((uint8_t)(a << 1) ^ (GF_REDUCTION & mask_from_bit((uint8_t)(a >> 7))));
}

uint8_t ct_mul(uint8_t a, uint8_t b)
{
    // The loop of gf_mul(), with "if (b & 1) product ^= a" replaced by a mask.
    uint8_t product = 0;
    for (int i = 0; i < BITS_PER_BYTE; i++)
    {
        product ^= a & mask_from_bit(b);
        a = ct_xtime(a);
        b >>= 1;
    }
    return product;
}

uint8_t ct_inv(uint8_t a)
{
    // a^254 = a^-1, with square-and-multiply as in gf_inv(). The branches only
    // depend on the public exponent 254, so the same multiplications happen for
    // every a; the multiplications themselves are ct_mul().
    uint8_t  result   = 1;
    uint8_t  base     = a;
    unsigned exponent = 254;
    while (exponent)
    {
        if (exponent & 1)
            result = ct_mul(result, base);
        base = ct_mul(base, base);
        exponent >>= 1;
    }
    return result;
}

/** @brief Rotates a byte left by n bits (1 <= n <= 7). */
static uint8_t rotl8(uint8_t b, unsigned n)
{
    return (uint8_t)((b << n) | (b >> (8 - n)));
}

uint8_t ct_sbox(uint8_t x)
{
    // Exactly compute_sbox_entry() from chapter 5: inverse, then the affine transform.
    const uint8_t b = ct_inv(x);
    return b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63;
}

uint8_t ct_inv_sbox(uint8_t y)
{
    // Undo the affine transform first (its inverse is another affine transform), then invert.
    const uint8_t b = rotl8(y, 1) ^ rotl8(y, 3) ^ rotl8(y, 6) ^ 0x05;
    return ct_inv(b);
}
