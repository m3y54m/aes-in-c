/**
 * @file padding.c
 * @brief PKCS#7 padding: extends a message to a whole number of blocks.
 *
 * @details Read docs/13-cbc-and-padding.md alongside this file.
 *
 * PKCS#7 (RFC 5652, section 6.3) always adds between 1 and 16 bytes, and
 * every added byte holds the number of bytes added:
 *
 *     "HELLO"            -> "HELLO" 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b
 *     "YELLOW SUBMARINE" -> "YELLOW SUBMARINE" 10 10 ... 10   (a whole extra block)
 *
 * Because padding is always added, the last byte of a padded message always
 * says how much to remove, so the padding can be removed without ambiguity.
 */

#include "aes_internal.h"
#include <string.h>

aes_error_t aes_pkcs7_pad(uint8_t* buffer, size_t length, size_t capacity, size_t* padded_length)
{
    if (!buffer || !padded_length)
        return AES_ERROR_INVALID_ARGUMENT;

    // 1 to 16 bytes, never 0: a message that already fills its last block gets a whole extra block.
    const size_t pad = AES_BLOCK_SIZE - (length % AES_BLOCK_SIZE);
    if (capacity < length || capacity - length < pad)
        return AES_ERROR_INVALID_LENGTH; // the buffer has no room for the padding

    memset(buffer + length, (int)pad, pad);
    *padded_length = length + pad;
    return AES_SUCCESS;
}

aes_error_t aes_pkcs7_unpad(const uint8_t* buffer, size_t length, size_t* unpadded_length)
{
    if (!buffer || !unpadded_length)
        return AES_ERROR_INVALID_ARGUMENT;
    if (length == 0 || length % AES_BLOCK_SIZE != 0)
        return AES_ERROR_INVALID_LENGTH;

    const uint8_t pad = buffer[length - 1];

    // Scan the whole last block, and do not stop at the first wrong byte: the
    // time taken should not reveal WHERE the padding is wrong (chapter 13
    // explains why such details matter: padding oracle attacks). Only the last
    // `pad` bytes must equal `pad`; earlier bytes are data. The loop uses | and
    // & rather than || and &&, which would skip work.
    // cppcheck-suppress bitwiseOnBoolean
    uint8_t bad = (uint8_t)((pad == 0) | (pad > AES_BLOCK_SIZE));
    for (size_t i = 0; i < AES_BLOCK_SIZE; i++)
    {
        const uint8_t in_padding = (uint8_t)(i < pad); // byte i, counted from the end
        // cppcheck-suppress bitwiseOnBoolean
        bad |= (uint8_t)(in_padding & (buffer[length - 1 - i] != pad));
    }
    if (bad)
        return AES_ERROR_INVALID_PADDING;

    *unpadded_length = length - pad;
    return AES_SUCCESS;
}
