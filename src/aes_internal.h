/**
 * @file aes_internal.h
 * @brief The individual building blocks of AES.
 *
 * @details Every AES transformation lives in its own source file so you can
 * study them one at a time. Each file matches a chapter of the course in docs/:
 *
 *   gf256.c          -> docs/04-finite-field-math.md
 *   sub_bytes.c      -> docs/05-subbytes.md
 *   shift_rows.c     -> docs/06-shiftrows.md
 *   mix_columns.c    -> docs/07-mixcolumns.md
 *   add_round_key.c  -> docs/08-addroundkey.md
 *   key_expansion.c  -> docs/09-key-expansion.md
 *   aes.c            -> docs/10-encryption.md, docs/11-decryption.md and the
 *                       key context of docs/12-modes-and-ecb.md
 *   mode_ecb.c       -> docs/12-modes-and-ecb.md
 *   mode_cbc.c       -> docs/13-cbc-and-padding.md
 *   padding.c        -> docs/13-cbc-and-padding.md
 *   mode_ctr.c       -> docs/14-ctr.md
 *   mode_gcm.c       -> docs/15-gcm.md
 *   constant_time.c  -> docs/16-constant-time.md
 *
 * This header is NOT part of the public API (see include/aes.h). It is used
 * internally, by the unit tests and by the tracing example.
 */

#ifndef AES_INTERNAL_H
#define AES_INTERNAL_H

#include "aes.h"
#include <stddef.h>
#include <stdint.h>

/** @brief Number of bytes in a 32-bit word (one column of the state). */
#define AES_WORD_SIZE 4

/**
 * @brief Overwrites memory with zeros in a way the compiler may not optimise away.
 * @details Key material and keystream should not be left lying around in memory after use.
 */
void aes_secure_zero(void* ptr, size_t n);

/* ============================================================================
 * Chapter 3: The state
 * ========================================================================= */

/** @brief Copies 16 input bytes into the state, column by column. */
void state_from_bytes(aes_state_t* state, const uint8_t bytes[AES_BLOCK_SIZE]);

/** @brief Copies the state back into 16 output bytes, column by column. */
void state_to_bytes(aes_state_t* state, uint8_t bytes[AES_BLOCK_SIZE]);

/* ============================================================================
 * Chapter 4: Arithmetic in the finite field GF(2^8)
 * ========================================================================= */

/** @brief Adds two field elements (bitwise XOR). Subtraction is the same operation. */
uint8_t gf_add(uint8_t a, uint8_t b);

/** @brief Multiplies a field element by x (that is, by {02}). */
uint8_t gf_xtime(uint8_t a);

/** @brief Multiplies two field elements. */
uint8_t gf_mul(uint8_t a, uint8_t b);

/** @brief Returns the multiplicative inverse of a field element ({00} maps to {00}). */
uint8_t gf_inv(uint8_t a);

/* ============================================================================
 * Chapter 5: SubBytes
 * ========================================================================= */

/** @brief The AES S-box: a precomputed table of compute_sbox_entry() for all 256 bytes. */
extern const uint8_t aes_sbox[256];

/** @brief The inverse S-box: aes_inv_sbox[aes_sbox[x]] == x. */
extern const uint8_t aes_inv_sbox[256];

/** @brief Computes one S-box entry from scratch (inverse in GF(2^8), then affine transform). */
uint8_t compute_sbox_entry(uint8_t x);

/** @brief S-box[x]: a table lookup, or ct_sbox() when built with AES_CONSTANT_TIME (chapter 16). */
uint8_t sbox_value(uint8_t x);

/** @brief Inverse S-box[x]: a table lookup, or ct_inv_sbox() when built with AES_CONSTANT_TIME. */
uint8_t inv_sbox_value(uint8_t x);

void sub_bytes(aes_state_t* state);
void inv_sub_bytes(aes_state_t* state);

/* ============================================================================
 * Chapter 6: ShiftRows
 * ========================================================================= */

void shift_rows(aes_state_t* state);
void inv_shift_rows(aes_state_t* state);

/* ============================================================================
 * Chapter 7: MixColumns
 * ========================================================================= */

void mix_columns(aes_state_t* state);
void inv_mix_columns(aes_state_t* state);

/* ============================================================================
 * Chapter 8: AddRoundKey
 * ========================================================================= */

/** @brief XORs a 16-byte round key (four words, one per column) into the state. */
void add_round_key(aes_state_t* state, const uint8_t round_key[AES_BLOCK_SIZE]);

/* ============================================================================
 * Chapter 9: Key expansion
 * ========================================================================= */

/** @brief Returns the number of rounds Nr for a key size, or 0 if the size is invalid. */
size_t aes_num_rounds(aes_key_size_t key_size);

/** @brief RotWord: [a0, a1, a2, a3] -> [a1, a2, a3, a0]. */
void rot_word(uint8_t word[AES_WORD_SIZE]);

/** @brief SubWord: applies the S-box to each of the four bytes of a word. */
void sub_word(uint8_t word[AES_WORD_SIZE]);

/* ============================================================================
 * Chapters 14 and 15: the keystream of CTR mode, shared with GCM
 * ========================================================================= */

/**
 * @brief Adds 1 to the last `width` bytes of a counter block, read as a big-endian number.
 * @details The carry stops at the edge of those bytes: they wrap around to zero. Runs in constant time.
 */
void ctr_increment(uint8_t counter[AES_BLOCK_SIZE], size_t width);

/**
 * @brief XORs `length` bytes of keystream AES(K, counter), AES(K, counter + 1), ... into the input.
 * @param[in,out] counter The first counter block; on return, the next unused one.
 * @param[in] counter_width How many of the last bytes count up: 16 for CTR, 4 for GCM.
 * @details The context must be initialised. input and output may be the same buffer.
 */
void ctr_xor_keystream(const aes_context_t* ctx, uint8_t counter[AES_BLOCK_SIZE], size_t counter_width,
                       const uint8_t* input, uint8_t* output, size_t length);

/* ============================================================================
 * Chapter 16: constant-time versions, without secret-dependent branches or table lookups
 * ========================================================================= */

/** @brief gf_xtime() without a branch. */
uint8_t ct_xtime(uint8_t a);

/** @brief gf_mul() without branches on the data. */
uint8_t ct_mul(uint8_t a, uint8_t b);

/** @brief gf_inv() built from ct_mul(): always the same sequence of multiplications. */
uint8_t ct_inv(uint8_t a);

/** @brief S-box[x], computed instead of looked up. */
uint8_t ct_sbox(uint8_t x);

/** @brief Inverse S-box[x], computed instead of looked up. */
uint8_t ct_inv_sbox(uint8_t y);

#endif // AES_INTERNAL_H
