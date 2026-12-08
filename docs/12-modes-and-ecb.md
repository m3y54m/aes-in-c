# Chapter 12: More Than One Block: the Key Context and ECB

> **Goals:** see why a block cipher alone can't encrypt a real message, prepare the key once for many blocks, and implement the most obvious mode of operation, ECB, to see exactly why it must not be used.

## From one block to a whole message

Chapters 9 to 11 built a complete block cipher. It does exactly one thing: turn **one 16-byte block** into another 16-byte block ([chapter 1](01-cryptography-basics.md#block-ciphers-and-stream-ciphers)). Real messages are longer: a short e-mail is a few hundred bytes, a photo a few million. A **mode of operation** is a recipe for using the block cipher, again and again, to encrypt a message of any length.

The next chapters build the classic modes one by one. Each one fixes a weakness of the one before:

| Chapter | Mode | What it adds |
|---------|------|--------------|
| 12 | **ECB** | The obvious approach: encrypt every block on its own. Leaks patterns. |
| [13](13-cbc-and-padding.md) | **CBC** | Chains the blocks together so equal blocks look different. Needs padding. |
| [14](14-ctr.md) | **CTR** | Turns AES into a stream cipher: no padding, blocks independent again, but safely. |
| [15](15-gcm.md) | **GCM** | Adds a tag that detects any change to the ciphertext. This is what you should use. |

## Expanding the key once: the key context

Every block of a message is encrypted with the **same key**, so it uses the same round keys. Until now, `aes_encrypt()` expanded the key on every call ([chapter 9](09-key-expansion.md)), which was fine for one block but wasteful for a million. The fix is to split the work into two parts:

1. **Once per key:** run the key expansion and keep the round keys in a **key context**.
2. **Once per block:** run the cipher with the round keys from the context.

> 💡 **Everyday picture: setting up the workbench.** A carpenter making 100 identical chairs sets up the saw, the jigs and the templates once, then cuts 100 chairs. Re-building the workbench before every chair would work, but nobody does it. The key context is the workbench; the blocks are the chairs.

The context is a small structure in [include/aes.h](../include/aes.h):

```c
typedef struct
{
    uint8_t round_keys[AES_MAX_EXPANDED_KEY_SIZE]; // round key i = round_keys[16*i .. 16*i+15]
    size_t  num_rounds;                            // Nr: 10, 12 or 14; 0 = not initialised
} aes_context_t;
```

with four functions around it, in [src/aes.c](../src/aes.c):

```c
aes_context_t ctx;
aes_init(&ctx, key, AES_KEY_SIZE_128);        // key expansion, once
aes_encrypt_block(&ctx, block_in, block_out); // as often as you like
aes_decrypt_block(&ctx, block_in, block_out);
aes_clear(&ctx);                              // wipe the round keys when done
```

`aes_encrypt()` and `aes_decrypt()` from chapter 10 still exist; they now simply call `aes_init()`, one block function and `aes_clear()`. `aes_clear()` overwrites the round keys with zeros (using a `volatile` pointer, so the compiler can't skip it), because the round keys reveal the key ([chapter 9](09-key-expansion.md#a-surprising-property)).

### Example: does it save time?

Encrypting a 1 MiB file with AES-128 means 65 536 blocks, so without a context the key is expanded 65 536 times instead of once. How much that costs depends on how fast the block itself is:

- **In this teaching code**, timing 65 536 blocks both ways shows a difference of only a few percent. The key expansion is cheap compared with the deliberately simple MixColumns, which calls the general `gf_mul()` 64 times per round.
- **In fast implementations** (hardware AES instructions, [chapter 16](16-constant-time.md#what-real-implementations-do)) a whole block takes only a few dozen CPU cycles, and the key expansion is no longer small next to it.

Speed is not the only reason, though. With a context, the round keys live in one place that is wiped exactly once, and the modes in the next chapters get a natural interface: "encrypt this message with this prepared key".

## ECB: Electronic Codebook

The most obvious mode: cut the message into 16-byte blocks and encrypt each one separately.

```
C1 = AES(K, P1)    C2 = AES(K, P2)    C3 = AES(K, P3)    ...
P1 = AES⁻¹(K, C1)  P2 = AES⁻¹(K, C2)  P3 = AES⁻¹(K, C3)  ...
```

The name comes from a **codebook**: for a fixed key, ECB is a giant dictionary that translates every possible 16-byte block into one fixed ciphertext block, the lookup table of [chapter 1](01-cryptography-basics.md#block-ciphers-and-stream-ciphers).

### In the code

[src/mode_ecb.c](../src/mode_ecb.c) is the shortest mode of all:

```c
aes_error_t aes_ecb_encrypt(const aes_context_t* ctx, const uint8_t* plaintext, uint8_t* ciphertext, size_t length)
```

loops over the blocks and calls `aes_encrypt_block()` for each one. ECB can't encrypt part of a block, so a length that isn't a multiple of 16 is rejected with `AES_ERROR_INVALID_LENGTH`. Messages of any length need **padding** first, the topic of [chapter 13](13-cbc-and-padding.md).

The test `test_ecb()` in [tests/test_modes.c](../tests/test_modes.c) checks the implementation against the ECB examples in NIST [SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final), Appendix F.1. The first block of F.1.1 is FIPS-197's own key with a different plaintext:

```
Key         2b7e151628aed2a6abf7158809cf4f3c
Block 1     6bc1bee22e409f96e93d7e117393172a  ->  3ad77bb40d7a3660a89ecaf32466ef97
```

## Why ECB must not be used

**Identical plaintext blocks give identical ciphertext blocks.** The codebook never changes, so anything that repeats in the plaintext repeats in the ciphertext.

### Example: a message that repeats itself

Encrypt the 32-byte message `YELLOW SUBMARINEYELLOW SUBMARINE` in ECB mode with the key `Thats my Kung Fu`. It's two identical 16-byte blocks, so:

```
block 1: "YELLOW SUBMARINE"  ->  023f6de1f6cebec7b93a91665c42eacc
block 2: "YELLOW SUBMARINE"  ->  023f6de1f6cebec7b93a91665c42eacc
```

An eavesdropper can't read the text, but immediately sees that "the second half repeats the first half". In a database of encrypted salaries, they'd see who earns the same as whom.

![ECB mode: two identical plaintext blocks produce two identical ciphertext blocks](images/mode-ecb.svg)

### Example: encrypting a picture

Pictures contain a lot of repetition: large areas of one colour become long runs of identical bytes. Here is a tiny 96 × 64 picture of a padlock, one byte per pixel, so every row of 96 pixels holds 6 blocks. Encrypted with ECB and drawn as pixels again, every block of plain background turns into the same block of "noise", and every block of the lock into another one. The noise is perfect, but the **shape** survives. With CBC (next chapter), the same picture becomes noise everywhere:

![A padlock picture, its ECB encryption in which the padlock is still visible, and its CBC encryption, which looks like random noise](images/ecb-image.svg)

This is the famous "ECB penguin" (a picture of the Linux mascot that is still recognisable after ECB encryption, see [Wikipedia](https://en.wikipedia.org/wiki/Block_cipher_mode_of_operation#Electronic_codebook_%28ECB%29)), drawn with a padlock.

> 💡 **Everyday picture: a substitution code for whole words.** Imagine a code book that replaces every word with a code word: "attack" → "TULIP", "dawn" → "RIVER". Nobody can read "TULIP RIVER", but after a week of messages an observer knows that TULIP comes before every attack. ECB is such a code book with 16-byte "words".

## What a better mode needs

The weakness has two sides, and the next modes fix both:

1. **Within a message**, equal blocks must not give equal ciphertext. Each block needs something that changes from block to block: the previous ciphertext block in CBC ([chapter 13](13-cbc-and-padding.md)), a counter in CTR ([chapter 14](14-ctr.md)).
2. **Between messages**, encrypting the same message twice must not give the same ciphertext, or an observer learns "this is the same message as yesterday". Every message needs a fresh starting value: an **initialisation vector (IV)** or **nonce**.

## Try it yourself

1. Run `./build/aes_modes ecb` and check that both ciphertext blocks are equal.
2. Change the second `YELLOW SUBMARINE` in the demo ([examples/aes_modes.c](../examples/aes_modes.c)) to `YELLOW SUBMARINF`. How many ciphertext bytes change, and in which block?
3. Write a small program that uses `aes_init()` and `aes_encrypt_block()` to encrypt the four blocks of SP 800-38A F.1.1 one by one, without `aes_ecb_encrypt()`. Compare with `test_ecb()`.
4. Time 65 536 calls of `aes_encrypt()` against one `aes_init()` plus 65 536 calls of `aes_encrypt_block()` (use `clock_gettime()` and a Release build). How big is the difference on your machine?
5. Look at the ECB picture above. Why do the vertical stripes appear? (Hint: what do the 6 blocks of two rows of plain background have in common?)

## Key takeaways

- A **mode of operation** uses a block cipher to encrypt messages of any length.
- The **key context** expands the key once and reuses the round keys for every block; `aes_clear()` wipes them afterwards.
- **ECB** encrypts every block on its own. Equal blocks give equal ciphertext, so patterns leak. Never use it for real data.
- Better modes make every block, and every message, encrypt differently.

---

[⬅ Chapter 11: Decryption](11-decryption.md) | Next: [Chapter 13: CBC and padding ➡](13-cbc-and-padding.md)
