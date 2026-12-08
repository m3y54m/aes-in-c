# Chapter 14: CTR Mode: AES as a Stream Cipher

> **Goals:** turn AES into a stream cipher by encrypting a counter, see why that removes the need for padding and makes every block independent again, and learn the one rule CTR mode must never break: a nonce is used only once.

## The idea: encrypt a counter, not the message

CBC fixed ECB's leak by chaining blocks together ([chapter 13](13-cbc-and-padding.md)), but it paid for it: encryption became sequential, and the message needed padding. **Counter mode (CTR)** takes a different route. It never puts the message through AES at all. Instead it encrypts a sequence of **counter blocks** and XORs the result, called the **keystream**, with the message:

```
keystream block i = AES(K, counter block i)
C_i = P_i ⊕ keystream block i
```

![CTR mode: AES encrypts nonce and counter to produce a keystream that is XORed with the plaintext](images/mode-ctr.svg)

This is exactly the **stream cipher** from [chapter 1](01-cryptography-basics.md#block-ciphers-and-stream-ciphers): each ciphertext byte is just the message byte XORed with the next keystream byte. AES is only used as a machine that turns counter values into unpredictable keystream.

> 💡 **Everyday picture: a one-time pad from a machine.** The perfect cipher is the *one-time pad*: XOR the message with truly random bytes that are as long as the message and never used again. Its problem is that both sides need those random bytes in advance. CTR mode builds the pad on demand: from a short key and a counter, AES produces as many random-looking bytes as needed, and anybody with the key can produce the same pad again.

## Counter blocks: a nonce and a block counter

The counter blocks must all be **different**, across all messages ever encrypted with the key. The usual layout splits the 16 bytes in two:

- a **nonce** ("number used once"): new for every message, the same for every block of that message;
- a **block counter**: 0 for the first block, 1 for the second, and so on.

![Counter blocks of one message: an 8-byte nonce followed by an 8-byte block counter that goes up by one for every block](images/ctr-counter-block.svg)

Different messages have different nonces, and the blocks of one message have different block counters, so no counter block ever repeats. [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final) leaves the details open; `aes_ctr_crypt()` simply treats the whole 16-byte block as one big-endian number and adds 1 to it. With the layout above, the block counter can count 2⁶⁴ blocks before it would run into the nonce.

## Why CTR is pleasant to use

- **No padding.** The keystream is cut to the length of the message, so 15 bytes of plaintext give 15 bytes of ciphertext. The padding problems of [chapter 13](13-cbc-and-padding.md) simply don't exist.
- **Decryption is encryption.** XORing the same keystream again removes it: `C ⊕ keystream = P`. The AES *inverse* cipher of [chapter 11](11-decryption.md) is never needed, which saves code and chip area.
- **Every block is independent.** Block 1000 only needs counter block 1000, so blocks can be encrypted in parallel, in any order, or the keystream can even be computed before the message arrives.

### Worked example: the first block of SP 800-38A F.5.1

SP 800-38A, Appendix F.5.1 uses FIPS-197's key `2b7e1516...` and the initial counter block `f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff`:

```
counter block 1   f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
AES(K, ...)   ->  ec8cdf7398607cb0f2d21675ea9ea1e4   keystream block 1
P1              ⊕ 6bc1bee22e409f96e93d7e117393172a
C1                874d6191b620e3261bef6864990db6ce
```

Counter block 2 is `f0f1...fdff00`: adding 1 to `...feff` carries into the byte before it. The test `test_ctr()` in [tests/test_modes.c](../tests/test_modes.c) checks all four blocks for AES-128 and AES-256, and that a 37-byte message encrypts to the first 37 bytes of the longer one.

## The one rule: never reuse a nonce

If two messages are encrypted with the **same key and the same nonce**, they use the same keystream, and XORing the two ciphertexts cancels it out:

```
C ⊕ C' = (P ⊕ keystream) ⊕ (P' ⊕ keystream) = P ⊕ P'
```

The attacker now has the XOR of two plaintexts. If they know or can guess one of them (a standard header, a file format, a greeting), the other one falls out: `P' = C ⊕ C' ⊕ P`.

> 💡 **Everyday picture: one stencil, two messages.** The keystream is like a random-noise transparency laid over the message. One message under the noise is unreadable. But if you lay the *same* transparency over two messages and an attacker gets both, they can line them up so the noise cancels out, leaving the two messages superimposed.

### Example: reading a message without the key

`./build/aes_modes ctr` encrypts two messages with the same counter block:

```
C1:               7a143ccbeeab22ddc8aced0f2e0db6d0      P1 = "PAY BOB $100.00."
C2:               7e3d00cbcf8b0498ccf4ae1f340ab7cf      P2 = secret
C1 xor C2:        04293c0021202645045843101a07011f
C1^C2^P1 = P2:    The code is 4711
```

The attacker never touched the key. Knowing one plaintext was enough.

How to keep nonces unique:

- **A message counter** (1, 2, 3, ...) is the simplest: it never repeats provided its state is stored durably and cannot roll back after a crash, restore from backup, or device restart. Multiple devices sharing a key must also use distinct counter ranges.
- **A random nonce** needs no state, but random values can collide. With 8 random bytes, a repeat becomes likely after about 2³² messages (the "birthday paradox"). That is a reason to avoid short random nonces, not why GCM uses 12-byte ones. GCM's 96-bit IV is the length that becomes a counter block as `J0 = IV ‖ 1`, with no GHASH of the IV and a cleaner security argument ([chapter 15](15-gcm.md)). The extra length also pushes a random collision much further out.

## Flipping bits, invisibly

CTR has the same weakness as CBC, only worse: flipping a ciphertext bit flips the **same plaintext bit**, and nothing else changes. In CBC the attack at least garbled the block before it; in CTR there is no trace at all.

### Example: changing $100 into $900 without the key

The payment order from [chapter 13](13-cbc-and-padding.md#example-from-100-to-900), now in CTR mode. The message is the 32-byte string `Pay to: Bob HallAmount:  $100.00`; the `|` below is only the demo's block separator, not part of the message. The digit `1` is `0x31` and `9` is `0x39`; they differ by `0x08`. The attacker XORs `0x08` into ciphertext byte 26, the position of the `1`:

```
sent:             Pay to: Bob Hall | Amount:  $100.00
received:         Pay to: Bob Hall | Amount:  $900.00
```

The decrypted message looks perfectly normal. **Encryption hides the content; it does not protect it from being changed.** [Chapter 15](15-gcm.md) adds the missing check.

## In the code

[src/mode_ctr.c](../src/mode_ctr.c) is short. The work happens in `ctr_xor_keystream()`, which GCM reuses in [chapter 15](15-gcm.md):

```c
for (size_t offset = 0; offset < length; offset += AES_BLOCK_SIZE)
{
    (void)aes_encrypt_block(ctx, counter, keystream);
    ctr_increment(counter, counter_width);

    const size_t remaining = length - offset;
    const size_t n         = remaining < AES_BLOCK_SIZE ? remaining : AES_BLOCK_SIZE; // the last block may be short
    for (size_t j = 0; j < n; j++)
        output[offset + j] = input[offset + j] ^ keystream[j];
}
```

`ctr_increment()` adds 1 to the last `counter_width` bytes of the counter block, read as a big-endian number: 16 bytes for CTR, 4 for GCM. The public function

```c
aes_error_t aes_ctr_crypt(const aes_context_t* ctx, const uint8_t initial_counter[16],
                          const uint8_t* input, uint8_t* output, size_t length);
```

encrypts and decrypts: call it twice with the same counter block and you get the message back.

## Try it yourself

1. Run `./build/aes_modes ctr`. Check that the 15-byte message gives a 15-byte ciphertext.
2. Decrypt the SP 800-38A F.5.1 ciphertext starting from counter block 3 (`f0f1...fdff01`) and only the last two ciphertext blocks. Why does that work in CTR but not in CBC?
3. Encrypt 32 bytes of zeros with CTR. What do you get, and why is that the keystream itself?
4. In the nonce-reuse demo, the attacker knew all of P1. What could they learn if they only knew that both messages are English text?
5. A program encrypts its first message with the counter blocks `N ‖ 0, N ‖ 1, N ‖ 2, ...` and, because of a bug, its second message with the same nonce N but a block counter starting at 1. Which keystream blocks do the two messages share, and what can an attacker learn?

## Key takeaways

- **CTR** encrypts counter blocks to make a keystream and XORs it with the message: AES becomes a stream cipher.
- No padding, no inverse cipher, and blocks can be processed in parallel or in any order.
- A counter block must **never repeat** under one key. Reusing a nonce gives away the XOR of two plaintexts.
- Flipping a ciphertext bit flips the same plaintext bit and nothing else: CTR, like CBC, needs authentication.

---

[⬅ Chapter 13: CBC and padding](13-cbc-and-padding.md) | Next: [Chapter 15: GCM ➡](15-gcm.md)
