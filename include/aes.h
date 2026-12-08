/**
 * @file aes.h
 * @brief Public API for a clean and simple AES implementation.
 *
 * @details This header defines the public interface for AES (Advanced
 * Encryption Standard). It supports key sizes of 128, 192, and 256 bits and
 * offers, in the order of the course:
 *
 *   - single-block encryption and decryption (docs/10-encryption.md, docs/11-decryption.md),
 *   - a key context that expands the key once (docs/12-modes-and-ecb.md),
 *   - the ECB, CBC, CTR and GCM modes of operation, and PKCS#7 padding
 *     (docs/12-modes-and-ecb.md to docs/15-gcm.md).
 *
 * Built with the CMake option AES_CONSTANT_TIME, the cipher computes the S-box
 * instead of looking it up (docs/16-constant-time.md).
 *
 * The implementation is designed for clarity and correctness, NOT for
 * production use; see docs/17-using-aes-safely.md.
 */

#ifndef AES_H
#define AES_H

#include <stddef.h>
#include <stdint.h>

/* ============================================================================
 * Public Compile-Time Constants
 * ========================================================================= */

/** @brief The block size for AES, which is always 128 bits (16 bytes). */
#define AES_BLOCK_SIZE 16

/** @brief The dimension of the square AES state matrix (4x4). */
#define AES_STATE_DIM 4

/**
 * @brief Maximum size for the expanded key schedule (for AES-256).
 * @details This is calculated as AES_BLOCK_SIZE * (max_rounds + 1),
 * which is 16 * (14 + 1) = 240 bytes.
 */
#define AES_MAX_EXPANDED_KEY_SIZE 240

/** @brief The size of a GCM authentication tag in bytes (chapter 15). */
#define AES_GCM_TAG_SIZE 16

/** @brief The recommended size of a GCM IV (nonce) in bytes: 96 bits. */
#define AES_GCM_IV_SIZE 12

/* ============================================================================
 * Public Enums and Typedefs
 * ========================================================================= */

/** @brief A type definition for the 4x4 byte AES state matrix. */
typedef uint8_t aes_state_t[AES_STATE_DIM][AES_STATE_DIM];

/**
 * @brief Enumeration of possible error codes returned by the AES functions.
 */
typedef enum
{
    AES_SUCCESS = 0,                    /**< The operation completed successfully. */
    AES_ERROR_UNSUPPORTED_KEY_SIZE,     /**< The provided key size is not supported. */
    AES_ERROR_MEMORY_ALLOCATION_FAILED, /**< Reserved: the library no longer allocates memory. */
    AES_ERROR_INVALID_ARGUMENT,         /**< A required pointer was NULL, or a context was not initialised. */
    AES_ERROR_INVALID_LENGTH,           /**< A length is not allowed, e.g. not a multiple of 16 bytes. */
    AES_ERROR_INVALID_PADDING,          /**< The padding at the end of a decrypted message is malformed. */
    AES_ERROR_AUTHENTICATION_FAILED,    /**< GCM: the tag does not match, so the message was modified. */
} aes_error_t;

/**
 * @brief Enumeration of supported AES key sizes in bytes.
 */
typedef enum
{
    AES_KEY_SIZE_128 = 16, /**< For 128-bit keys (16 bytes). */
    AES_KEY_SIZE_192 = 24, /**< For 192-bit keys (24 bytes). */
    AES_KEY_SIZE_256 = 32  /**< For 256-bit keys (32 bytes). */
} aes_key_size_t;

/**
 * @brief An expanded key, ready to encrypt or decrypt any number of blocks.
 *
 * @details Fill it with aes_init() and wipe it with aes_clear() when done.
 * See docs/12-modes-and-ecb.md.
 */
typedef struct
{
    uint8_t round_keys[AES_MAX_EXPANDED_KEY_SIZE]; /**< Round key i is round_keys[16 * i .. 16 * i + 15]. */
    size_t  num_rounds;                            /**< Nr: 10, 12 or 14. 0 means "not initialised". */
} aes_context_t;

/* ============================================================================
 * Public API: one block (chapters 9 to 11)
 * ========================================================================= */

/**
 * @brief Expands the given AES key into a round key schedule.
 *
 * @details This is the AES key schedule (FIPS-197 section 5.2). Round key i
 * occupies bytes [16 * i, 16 * i + 15] of the output.
 *
 * @param[out] expanded_key A pointer to the buffer where the expanded key will be stored.
 * It must hold at least expanded_key_size bytes, and expanded_key_size must be at least
 * key_size. Use 16 * (Nr + 1): 176, 208 or 240 bytes for 128, 192 or 256-bit keys.
 * @param[in]  key A pointer to the original AES key.
 * @param[in]  key_size The size of the key (use AES_KEY_SIZE_128, AES_KEY_SIZE_192, or AES_KEY_SIZE_256).
 * @param[in]  expanded_key_size The total size of the expanded_key buffer.
 */
void aes_expand_key(uint8_t* expanded_key, const uint8_t* key, aes_key_size_t key_size, size_t expanded_key_size);

/**
 * @brief Encrypts a single 16-byte block of data using AES.
 *
 * @param[in]  plaintext A pointer to the 16-byte plaintext block to be encrypted.
 * @param[out] ciphertext A pointer to the 16-byte buffer where the resulting ciphertext will be stored.
 * @param[in]  key A pointer to the AES key.
 * @param[in]  key_size The size of the key (128, 192, or 256 bits).
 * @return AES_SUCCESS on success, or an appropriate aes_error_t on failure.
 */
aes_error_t aes_encrypt(const uint8_t* plaintext, uint8_t* ciphertext, const uint8_t* key, aes_key_size_t key_size);

/**
 * @brief Decrypts a single 16-byte block of data using AES.
 *
 * @param[in]  ciphertext A pointer to the 16-byte ciphertext block to be decrypted.
 * @param[out] plaintext A pointer to the 16-byte buffer where the resulting plaintext will be stored.
 * @param[in]  key A pointer to the AES key.
 * @param[in]  key_size The size of the key (128, 192, or 256 bits).
 * @return AES_SUCCESS on success, or an appropriate aes_error_t on failure.
 */
aes_error_t aes_decrypt(const uint8_t* ciphertext, uint8_t* plaintext, const uint8_t* key, aes_key_size_t key_size);

/* ============================================================================
 * Public API: the key context (chapter 12)
 * ========================================================================= */

/**
 * @brief Expands a key once, so it can be used for many blocks.
 *
 * @param[out] ctx The context to fill.
 * @param[in]  key A pointer to the AES key.
 * @param[in]  key_size The size of the key (128, 192, or 256 bits).
 * @return AES_SUCCESS, AES_ERROR_INVALID_ARGUMENT or AES_ERROR_UNSUPPORTED_KEY_SIZE.
 */
aes_error_t aes_init(aes_context_t* ctx, const uint8_t* key, aes_key_size_t key_size);

/**
 * @brief Encrypts one 16-byte block with an initialised context.
 * @details input and output may point to the same buffer.
 * @return AES_SUCCESS, or AES_ERROR_INVALID_ARGUMENT for NULL pointers or an uninitialised context.
 */
aes_error_t aes_encrypt_block(const aes_context_t* ctx, const uint8_t input[AES_BLOCK_SIZE],
                              uint8_t output[AES_BLOCK_SIZE]);

/**
 * @brief Decrypts one 16-byte block with an initialised context.
 * @details input and output may point to the same buffer.
 * @return AES_SUCCESS, or AES_ERROR_INVALID_ARGUMENT for NULL pointers or an uninitialised context.
 */
aes_error_t aes_decrypt_block(const aes_context_t* ctx, const uint8_t input[AES_BLOCK_SIZE],
                              uint8_t output[AES_BLOCK_SIZE]);

/** @brief Overwrites the round keys with zeros and marks the context as uninitialised. */
void aes_clear(aes_context_t* ctx);

/* ============================================================================
 * Public API: modes of operation (chapters 12 to 15)
 *
 * All modes take an initialised context. Unless noted otherwise, input and
 * output may point to the same buffer (in-place operation).
 * ========================================================================= */

/**
 * @brief ECB mode: encrypts every 16-byte block on its own. Do not use it for real data (chapter 12).
 * @param[in] length Must be a multiple of 16 bytes.
 * @return AES_SUCCESS, AES_ERROR_INVALID_ARGUMENT or AES_ERROR_INVALID_LENGTH.
 */
aes_error_t aes_ecb_encrypt(const aes_context_t* ctx, const uint8_t* plaintext, uint8_t* ciphertext, size_t length);

/** @brief ECB mode decryption; see aes_ecb_encrypt(). */
aes_error_t aes_ecb_decrypt(const aes_context_t* ctx, const uint8_t* ciphertext, uint8_t* plaintext, size_t length);

/**
 * @brief CBC mode: XORs every plaintext block with the previous ciphertext block before encrypting it (chapter 13).
 * @param[in] iv The 16-byte initialisation vector. Use a new, unpredictable (random) IV for every message.
 * @param[in] length Must be a multiple of 16 bytes; pad the message first, e.g. with aes_pkcs7_pad().
 * @return AES_SUCCESS, AES_ERROR_INVALID_ARGUMENT or AES_ERROR_INVALID_LENGTH.
 */
aes_error_t aes_cbc_encrypt(const aes_context_t* ctx, const uint8_t iv[AES_BLOCK_SIZE], const uint8_t* plaintext,
                            uint8_t* ciphertext, size_t length);

/** @brief CBC mode decryption with the IV used for encryption; see aes_cbc_encrypt(). */
aes_error_t aes_cbc_decrypt(const aes_context_t* ctx, const uint8_t iv[AES_BLOCK_SIZE], const uint8_t* ciphertext,
                            uint8_t* plaintext, size_t length);

/**
 * @brief Appends PKCS#7 padding: 1 to 16 bytes, each holding the number of bytes added (chapter 13).
 * @param[in,out] buffer The message, followed by room for the padding.
 * @param[in]  length The length of the message.
 * @param[in]  capacity The size of the buffer: at least length + 16 is always enough.
 * @param[out] padded_length The new length, a multiple of 16.
 * @return AES_SUCCESS, AES_ERROR_INVALID_ARGUMENT or AES_ERROR_INVALID_LENGTH (buffer too small).
 */
aes_error_t aes_pkcs7_pad(uint8_t* buffer, size_t length, size_t capacity, size_t* padded_length);

/**
 * @brief Checks and removes PKCS#7 padding. The buffer is not modified; only the length shrinks.
 * @param[out] unpadded_length The length of the message without its padding.
 * @return AES_SUCCESS, AES_ERROR_INVALID_ARGUMENT, AES_ERROR_INVALID_LENGTH or AES_ERROR_INVALID_PADDING.
 */
aes_error_t aes_pkcs7_unpad(const uint8_t* buffer, size_t length, size_t* unpadded_length);

/**
 * @brief CTR mode: XORs the message with the keystream AES(K, counter), AES(K, counter + 1), ... (chapter 14).
 *
 * @details Encryption and decryption are the same operation. Any length works; no padding is needed.
 * The counter block is read as one 128-bit big-endian number. A common layout is an 8-byte nonce
 * followed by an 8-byte block counter starting at zero.
 *
 * @param[in] initial_counter The first counter block. NEVER use the same counter blocks twice with one key.
 * @return AES_SUCCESS or AES_ERROR_INVALID_ARGUMENT.
 */
aes_error_t aes_ctr_crypt(const aes_context_t* ctx, const uint8_t initial_counter[AES_BLOCK_SIZE], const uint8_t* input,
                          uint8_t* output, size_t length);

/**
 * @brief GCM mode: encrypts with CTR and computes a tag that authenticates the ciphertext and the
 *        associated data (chapter 15).
 *
 * @param[in]  iv The IV (nonce). Use AES_GCM_IV_SIZE (12) bytes and NEVER reuse one with the same key.
 * @param[in]  aad Associated data: authenticated, but not encrypted (e.g. a header). May be NULL if aad_length is 0.
 * @param[out] tag The 16-byte authentication tag, sent along with the ciphertext.
 * @return AES_SUCCESS, AES_ERROR_INVALID_ARGUMENT or AES_ERROR_INVALID_LENGTH (empty IV or message too long).
 */
aes_error_t aes_gcm_encrypt(const aes_context_t* ctx, const uint8_t* iv, size_t iv_length, const uint8_t* aad,
                            size_t aad_length, const uint8_t* plaintext, uint8_t* ciphertext, size_t length,
                            uint8_t tag[AES_GCM_TAG_SIZE]);

/**
 * @brief GCM mode decryption: checks the tag first and only decrypts if it matches.
 * @return AES_SUCCESS, or AES_ERROR_AUTHENTICATION_FAILED if the ciphertext, the associated data, the IV or
 *         the tag was changed; the output buffer is then left untouched.
 */
aes_error_t aes_gcm_decrypt(const aes_context_t* ctx, const uint8_t* iv, size_t iv_length, const uint8_t* aad,
                            size_t aad_length, const uint8_t* ciphertext, uint8_t* plaintext, size_t length,
                            const uint8_t tag[AES_GCM_TAG_SIZE]);

/**
 * @brief Converts an AES error code to a human-readable string.
 *
 * @param[in] error_code The error code to convert.
 * @return A constant string describing the error.
 */
const char* aes_error_to_string(aes_error_t error_code);

#endif // AES_H
