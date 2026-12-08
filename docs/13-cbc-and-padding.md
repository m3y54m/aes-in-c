# Chapter 13: CBC Mode and Padding

> **Goals:** chain the blocks of a message together so equal blocks no longer look equal, understand what the initialisation vector is for, extend a message to a whole number of blocks with padding, and see why careless padding checks have broken real systems.

## The idea: mix in the previous ciphertext block

ECB failed because every block was encrypted on its own ([chapter 12](12-modes-and-ecb.md)). **Cipher Block Chaining (CBC)** fixes that by XORing each plaintext block with the **previous ciphertext block** before encrypting it. The first block has no previous ciphertext block, so it uses an **initialisation vector (IV)** instead:

```
C1 = AES(K, P1 ⊕ IV)     C2 = AES(K, P2 ⊕ C1)     C3 = AES(K, P3 ⊕ C2)     ...
```

![CBC encryption: each plaintext block is XORed with the previous ciphertext block (or the IV) before encryption](images/mode-cbc.svg)

Now every ciphertext block depends on its own plaintext block **and every block before it**. Two equal plaintext blocks are XORed with different values, so they encrypt differently.

> 💡 **Everyday picture: a chain of dominoes.** In ECB every block is a separate domino standing on its own. In CBC each domino leans on the one before it: the state of block 5 depends on everything that fell before. And the IV is the push that starts the chain: a different push makes the whole chain fall differently.

### Example: `YELLOW SUBMARINE` twice, again

The message that ECB leaked in chapter 12, now encrypted with CBC (key `Thats my Kung Fu`, IV `000102...0f`):

```
block 1: "YELLOW SUBMARINE"  ->  c4dbfb2f41a034b1b5f2f61375ff7fbb
block 2: "YELLOW SUBMARINE"  ->  cab1484462f5ba172867fb8332536d5f
```

Nothing in the ciphertext reveals that the two halves are equal. The padlock picture from chapter 12 shows the same thing on a larger scale: with CBC it becomes noise everywhere.

## Decryption

To undo `C_i = AES(K, P_i ⊕ C_(i-1))`, decrypt and then remove the XOR:

```
P1 = AES⁻¹(K, C1) ⊕ IV     P2 = AES⁻¹(K, C2) ⊕ C1     P3 = AES⁻¹(K, C3) ⊕ C2     ...
```

![CBC decryption: each ciphertext block is decrypted and then XORed with the previous ciphertext block (or the IV)](images/mode-cbc-decrypt.svg)

Two consequences follow directly from the formulas:

- **Encryption is sequential, decryption is not.** To encrypt block 3 you need C2, so you must encrypt block 2 first. To decrypt block 3 you only need C3 and C2, both already in the ciphertext, so all blocks can be decrypted in parallel (or just one block in the middle of a file).
- **The receiver needs the IV.** It is sent along with the ciphertext, usually in front of it. It is not secret.

### Worked example: the first block of SP 800-38A F.2.1

NIST [SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final), Appendix F.2.1 encrypts four blocks with FIPS-197's key `2b7e1516...` and the IV `000102030405060708090a0b0c0d0e0f`. The first block:

```
P1                6bc1bee22e409f96e93d7e117393172a
IV              ⊕ 000102030405060708090a0b0c0d0e0f
P1 ⊕ IV           6bc0bce12a459991e134741a7f9e1925
AES(K, ...)   ->  7649abac8119b246cee98e9b12e9197d   = C1
```

C1 is then XORed into P2, and so on. The test `test_cbc()` in [tests/test_modes.c](../tests/test_modes.c) checks all four blocks, for AES-128 and AES-256.

## The IV must be unpredictable

The IV does for whole messages what chaining does for blocks: encrypting the same message twice with different IVs gives completely different ciphertexts. For CBC the IV must be more than unique: it must be **unpredictable** to an attacker, which in practice means a fresh **random** IV for every message (SP 800-38A, Appendix C).

Why isn't "unique" enough? Suppose an attacker saw `C1 = AES(K, P1 ⊕ IV1)` and wants to know whether P1 is `YES` or `NO`. If they can predict the IV of the next message, IV2, and can make the victim encrypt a message of their choice (common on the web), they choose the plaintext `guess ⊕ IV1 ⊕ IV2`. It is encrypted as `AES(K, guess ⊕ IV1 ⊕ IV2 ⊕ IV2) = AES(K, guess ⊕ IV1)`, which equals C1 exactly when the guess is right. The **BEAST** attack on TLS 1.0 (2011) did exactly this, because TLS 1.0 used the last ciphertext block of one message as the IV of the next.

## What one changed bit does

Flip one bit of ciphertext block C1 and decrypt:

- **P1** is decrypted from the changed C1, so it becomes 16 bytes of garbage (AES's avalanche effect, [chapter 1](01-cryptography-basics.md#confusion-and-diffusion)).
- **P2** is `AES⁻¹(K, C2) ⊕ C1`. C2 is unchanged, so the **same single bit** flips in P2.
- Everything after P2 is untouched.

That second point is a gift to an attacker. They can't read the message, but they can change chosen bits of a block, at the price of garbling the block before it.

### Example: from $100 to $900

`./build/aes_modes cbc` encrypts the 32-byte payment order `Pay to: Bob HallAmount:  $100.00` (two blocks, with no character between `Hall` and `Amount`). The `|` in the printout below is only a display separator between those blocks. The program then flips bit 3 of byte 10 of C1, because `'1' = 0x31` and `'9' = 0x39` differ only there. That `1` is byte 10 of the second block.

```
sent:         Pay to: Bob Hall | Amount:  $100.00
received:     .M..^.=ki....... | Amount:  $900.00
```

The first block is destroyed, but if the receiving program only looks at the amount, the attacker just multiplied the payment by nine without knowing the key. **Encryption alone does not protect the integrity of a message.** [Chapter 15](15-gcm.md) adds the missing piece: a tag that detects any change.

## Padding: messages that don't fill the last block

CBC, like ECB, only works on whole blocks. A message of 17 bytes needs a second block, and the 15 empty bytes of that block must be filled with something the receiver can recognise and remove again. That is **padding**.

### Choosing a padding scheme

Several schemes are in use. Here is what each one adds to the 5-byte message `HELLO`, and what the receiver does:

| Scheme | Added to `HELLO` | Removing it | Notes |
|--------|------------------|-------------|-------|
| **Zero padding** | `00` × 11 | Strip trailing `00` bytes | **Ambiguous**: a message that really ends in `00` bytes loses them. Only safe if the length is known some other way. |
| **PKCS#7** ([RFC 5652](https://www.rfc-editor.org/rfc/rfc5652#section-6.3)) | `0b` × 11 | Read the last byte n, check and remove n bytes | The most widely used scheme (OpenSSL's default; Java calls it `PKCS5Padding`). |
| **Bit padding** (ISO/IEC 7816-4) | `80` then `00` × 10 | Strip `00` bytes, then the `80` | The method suggested in SP 800-38A, Appendix A: a single 1 bit, then 0 bits. |
| **ANSI X9.23** | `00` × 10, then `0b` | Read the last byte n, remove n bytes | Like PKCS#7, but only the count byte is checked. |
| **Ciphertext stealing** ([SP 800-38A addendum](https://csrc.nist.gov/pubs/sp/800/38/a/sup/final)) | nothing | Rearranges the last two blocks instead | The ciphertext is exactly as long as the plaintext. More complex. |

The schemes that can be removed without knowing the length — PKCS#7, bit padding and ANSI X9.23 — **always add padding**, even when the message already fills its last block. Otherwise the receiver couldn't tell a message that ends in `0b` × 11 from a padded one. Zero padding does not follow that rule, which is why a message ending in `00` is ambiguous, and ciphertext stealing adds nothing at all.

This project implements **PKCS#7**: it's the one you are most likely to meet, and removing it is simple to explain and to check. The ideas below apply to the others as well.

### PKCS#7

Add **n** bytes, each with the value **n**, where n is between 1 and 16:

![PKCS#7 padding of three messages: HELLO gets 11 bytes of 0b, a 17-byte message gets 15 bytes of 0f in a second block, and a full 16-byte block gets a whole extra block of 10](images/pkcs7-padding.svg)

To remove it, read the **last byte** n, check that it is between 1 and 16 and that the last n bytes all equal n, then drop them. A message of exactly 16 bytes grows to 32: the extra block of `10` bytes is the price of never being ambiguous.

### Example: `Two One Nine Two!`

The 17-byte message from the CBC demo, padded and encrypted (`./build/aes_modes cbc`):

```
padded:      54776f204f6e65204e696e652054776f 210f0f0f0f0f0f0f0f0f0f0f0f0f0f0f
ciphertext:  71fe8019ffd9fbcd3ab5f5ea6f2ad1ca d17ee0af4d1fb86e41c30d35ac84fe74
```

The `21` is the `!`; it is followed by fifteen `0f` bytes.

## In the code

[src/mode_cbc.c](../src/mode_cbc.c) follows the formulas. Encryption keeps the previous ciphertext block in `previous`:

```c
memcpy(previous, iv, AES_BLOCK_SIZE);
for (size_t offset = 0; offset < length; offset += AES_BLOCK_SIZE)
{
    for (size_t j = 0; j < AES_BLOCK_SIZE; j++)
        block[j] = plaintext[offset + j] ^ previous[j];
    (void)aes_encrypt_block(ctx, block, previous);
    memcpy(ciphertext + offset, previous, AES_BLOCK_SIZE);
}
```

Decryption copies each ciphertext block into `current` before decrypting it. That makes in-place decryption (plaintext and ciphertext in the same buffer) work: the block is still needed as `previous` for the next block after its plaintext has overwritten it.

[src/padding.c](../src/padding.c) has `aes_pkcs7_pad()` and `aes_pkcs7_unpad()`. Padding needs room in the buffer, so `aes_pkcs7_pad()` takes the buffer's capacity and returns `AES_ERROR_INVALID_LENGTH` if the padding doesn't fit (16 extra bytes are always enough). `aes_pkcs7_unpad()` doesn't move any bytes; it only returns the shorter length:

```c
uint8_t message[48] = "Two One Nine Two!";
size_t  padded_length, length;

aes_pkcs7_pad(message, 17, sizeof(message), &padded_length);       // 32
aes_cbc_encrypt(&ctx, iv, message, message, padded_length);       // in place
aes_cbc_decrypt(&ctx, iv, message, message, padded_length);
if (aes_pkcs7_unpad(message, padded_length, &length) != AES_SUCCESS)
    return reject_message();                                       // otherwise length is 17 again
```

## Padding oracle attacks: why the check matters

Removing padding can fail: after decryption, the last byte might be `00`, or `05` followed by bytes that aren't all `05`. A server that reports "bad padding" **differently** from other errors (a different message, a different error code, or just a different response time) gives the attacker a **padding oracle**: a yes/no answer to "does this ciphertext decrypt to valid padding?". Serge Vaudenay showed in 2002 that this is enough to decrypt any message, without the key.

Here is the core trick, for the last byte of a block C2. The attacker sends a two-block message `X, C2`, where X is their own choice. It decrypts to `P' = AES⁻¹(K, C2) ⊕ X`.

1. Try all 256 values for the last byte of X. For one of them the server says "padding OK", which almost always means the last byte of P' is `01`.
2. Then `AES⁻¹(K, C2)` ends in `X_last ⊕ 01`, and the real plaintext byte is that value XORed with the last byte of the real C1.
3. Fix the last byte so it decrypts to `02`, try all 256 values for the byte before it until the padding `02 02` is accepted, and so on.

At most 256 queries per byte reveal the whole message. Variants of this attack broke SSL 3.0 (POODLE, 2014), and timing differences in TLS's CBC handling made it work even when error messages were identical (Lucky Thirteen, 2013).

`aes_pkcs7_unpad()` does two things right: it always scans all 16 bytes of the last block without stopping at the first wrong one (so the time taken doesn't depend on where the padding breaks), and it reports every bad padding with the same error. The check itself only requires the last n bytes to equal n; the earlier bytes of the block are data, not padding. But that is not a real defence: as long as a modified ciphertext gets decrypted at all, a careless caller can still leak the difference. The real fix is to check that the ciphertext is **authentic before decrypting it**, which is exactly what GCM does ([chapter 15](15-gcm.md)).

## Try it yourself

1. Run `./build/aes_modes cbc` and compare the two ciphertext blocks of `YELLOW SUBMARINE` with the ECB result from chapter 12.
2. Decrypt the SP 800-38A ciphertext with a **wrong** IV. Which blocks come out wrong, and why only those?
3. In the `$100` demo, `Bob` is in block 1. P1 is `AES⁻¹(K, C1) ⊕ IV`, and the IV travels with the ciphertext. Which bit of the IV would an attacker flip to turn `Bob` into `Rob` (`B` = `0x42`, `R` = `0x52`), and what happens to the rest of the message?
4. Pad the messages `""` (empty), `"A"` and a 15-byte message with `aes_pkcs7_pad()`. How long is each result?
5. Implement bit padding (`80 00 00 ...`) and its removal. Why does it also always add at least one byte?

## Key takeaways

- **CBC** XORs each plaintext block with the previous ciphertext block, so equal blocks encrypt differently. Encryption is sequential; decryption can run in parallel.
- The **IV** must be fresh and **unpredictable** (random) for every message; it is sent with the ciphertext and is not secret.
- A flipped ciphertext bit garbles one block and flips the same bit in the next: CBC alone does not protect integrity.
- **Padding** fills the last block. This project uses **PKCS#7**: n bytes of value n, always added.
- Padding errors must not leak. The real defence is to authenticate the ciphertext before decrypting it.

---

[⬅ Chapter 12: The key context and ECB](12-modes-and-ecb.md) | Next: [Chapter 14: CTR mode ➡](14-ctr.md)
