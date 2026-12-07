# Chapter 12: Using AES Safely in the Real World

> **Goals:** understand why "AES" alone doesn't make data secure, learn the basic modes of operation, and know why you should use a vetted library instead of this code for real data.

## AES encrypts exactly one block

Everything so far encrypts **one 16-byte block**. Real messages are longer, and real attackers do more than just read ciphertext. To build something secure you also need:

1. a **mode of operation** to handle messages of any length,
2. **authentication**, so tampering is detected,
3. **unique nonces/IVs**, so the same message never encrypts the same way twice,
4. an implementation that doesn't **leak the key** through timing or power use,
5. good **key management**.

## Modes of operation

### ECB (Electronic Codebook): don't use it

The obvious approach: split the message into 16-byte blocks and encrypt each one separately.

```
C1 = AES(K, P1)    C2 = AES(K, P2)    C3 = AES(K, P3) ...
```

The problem: **identical plaintext blocks give identical ciphertext blocks**. Patterns in the data survive encryption. The famous example is a bitmap image of the Linux penguin "encrypted" with ECB, where the penguin is still perfectly recognisable ([Wikipedia](https://en.wikipedia.org/wiki/Block_cipher_mode_of_operation#Electronic_codebook_%28ECB%29)).

#### Example: ECB leaks repetition

Encrypt the 32-byte message `YELLOW SUBMARINEYELLOW SUBMARINE` in ECB mode with the key `Thats my Kung Fu`. It's two identical 16-byte blocks, so:

```
block 1: "YELLOW SUBMARINE"  ->  023f6de1f6cebec7b93a91665c42eacc
block 2: "YELLOW SUBMARINE"  ->  023f6de1f6cebec7b93a91665c42eacc
```

An eavesdropper can't read the text, but immediately sees that "the second half repeats the first half". In a database of encrypted salaries, they'd see who earns the same as whom. In an image, they'd see the outline of the picture.

![ECB mode: two identical plaintext blocks produce two identical ciphertext blocks](images/mode-ecb.svg)

### CBC (Cipher Block Chaining)

Each plaintext block is XORed with the previous ciphertext block before encryption. The first block uses a random **initialisation vector (IV)**:

```
C1 = AES(K, P1 ⊕ IV)    C2 = AES(K, P2 ⊕ C1)    C3 = AES(K, P3 ⊕ C2) ...
```

![CBC mode: each plaintext block is XORed with the previous ciphertext block (or the IV) before encryption](images/mode-cbc.svg)

Identical blocks now encrypt differently. CBC needs **padding** (usually PKCS#7) when the message isn't a multiple of 16 bytes, and careless handling of padding errors has led to real attacks ("padding oracle" attacks).

### CTR (Counter mode)

Encrypt a counter to produce a stream of pseudo-random bytes (a **keystream**) and XOR it with the message:

```
keystream block i = AES(K, nonce || i)
C_i = P_i ⊕ keystream block i
```

![CTR mode: AES encrypts nonce and counter to produce a keystream that is XORed with the plaintext](images/mode-ctr.svg)

CTR turns AES into a stream cipher: no padding, blocks can be processed in parallel, and decryption uses AES *encryption* too. Its one absolute rule: **never reuse a nonce with the same key**. If you do, `C ⊕ C' = P ⊕ P'` and the security collapses.

> 💡 **Everyday picture: one stencil, two messages.** The keystream is like a random-noise transparency laid over the message. One message under the noise is unreadable. But if you lay the *same* transparency over two messages and an attacker gets both, they can line them up so the noise cancels out, leaving the two messages superimposed. If they know or guess one message (say, a standard e-mail header), the other one falls out: `P' = C ⊕ C' ⊕ P`.

### GCM and other AEAD modes: what you should actually use

None of the modes above detects **tampering**. An attacker can flip bits in a CTR ciphertext and the same bits flip in the decrypted plaintext.

#### Example: changing $100 into $900 without the key

Suppose a CTR-encrypted payment message contains `PAY $100`, and the attacker knows (or guesses) where the amount is. The digit `1` is `0x31` and `9` is `0x39`; they differ by `0x08`. The attacker XORs `0x08` into the matching ciphertext byte. When the bank decrypts, the keystream is removed as usual and out comes:

```
0x31 ⊕ 0x08 = 0x39     "PAY $100"  ->  "PAY $900"
```

The attacker never learned the key and never decrypted anything, yet changed the message in a meaningful way. Encryption hides content; it does **not** protect integrity.

> 💡 **Everyday picture: a sealed envelope vs. a tamper-evident seal.** Encryption is an opaque envelope: nobody can read the letter. Authentication is the tamper-evident seal: if anybody opens or alters it, the recipient notices. You want both.

**Authenticated encryption** (AEAD) modes combine encryption with a tag that proves the ciphertext wasn't modified:

- **AES-GCM**: CTR mode + a polynomial MAC (GHASH). The most widely used, e.g. in TLS.
- **AES-GCM-SIV**: like GCM, but much more forgiving if a nonce is accidentally reused.
- **AES-CCM**: CTR + CBC-MAC, common in embedded and wireless protocols.
- **ChaCha20-Poly1305**: a non-AES alternative, fast in software.

**Rule of thumb: use an AEAD mode, never raw ECB/CBC/CTR, unless you really know why.**

## Side-channel attacks

A cipher can be mathematically perfect and still leak its key through **how** it runs:

- **Cache-timing attacks:** this implementation looks up secret-dependent bytes in the S-box table ([chapter 5](05-subbytes.md)). Which parts of the table end up in the CPU cache depends on the key, and attackers have recovered full AES keys by measuring memory access times, even across processes and virtual machines.
- **Timing of `gf_mul`:** the `if (b & 1)` branch takes different paths depending on secret data.
- **Power analysis and electromagnetic leaks** are a major concern on smart cards and microcontrollers.

> 💡 **Everyday picture: the safe-cracker.** In films, a safe-cracker presses an ear to the safe and listens to the clicks of the dial. The lock's design is perfectly fine; the *sound it makes while working* gives the combination away. Side-channel attacks listen to the "clicks" of a computer: how long an operation takes, which memory it touches, how much power it draws.

Defences include **hardware AES instructions** (AES-NI on x86, ARMv8 Crypto Extensions) which run in constant time, **bitsliced** software implementations without table lookups, and masking techniques on embedded devices.

## Other practical concerns

- **Keys must be random.** Generate them with a cryptographically secure random number generator (e.g. `getrandom()` on Linux, `BCryptGenRandom` on Windows), never with `rand()`. If you derive keys from passwords, use a password-hashing function such as Argon2, scrypt or PBKDF2.
- **Don't keep keys around.** This code wipes its expanded key with `secure_zero_memory()`; real libraries go further.
- **AES-128 vs AES-256.** AES-128 is secure today. AES-256 offers a larger margin, including against future quantum computers (Grover's algorithm roughly halves the effective key length).

## What to use instead of this repository

| Library | Notes |
|---------|-------|
| [libsodium](https://doc.libsodium.org/) | Easy, hard-to-misuse API (AES-256-GCM and XChaCha20-Poly1305) |
| [OpenSSL](https://www.openssl.org/) / [BoringSSL](https://boringssl.googlesource.com/boringssl/) | Use the high-level `EVP_` AEAD interfaces |
| [Mbed TLS](https://www.trustedfirmware.org/projects/mbed-tls/) | Popular on embedded systems |
| Your platform | Windows CNG, Apple CryptoKit, Java `javax.crypto`, Python `cryptography`, Go `crypto/cipher`, ... |

## Try it yourself

These are great exercises **for learning**, built on `aes_encrypt()` from [include/aes.h](../include/aes.h):

1. Implement ECB for a multi-block message. Encrypt a message with two identical 16-byte blocks and observe the identical ciphertext blocks.
2. Implement CTR mode. Verify it against the AES-CTR test vectors in [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final), Appendix F.5.
3. Encrypt two different messages with CTR using the **same** nonce, XOR the ciphertexts, and see the XOR of the plaintexts appear.
4. Implement CBC with PKCS#7 padding and check it against SP 800-38A Appendix F.2.

## Key takeaways

- AES is a building block, not a complete solution. Use an **authenticated mode** like AES-GCM.
- Never reuse a nonce with the same key; never use ECB for real data.
- Table-based implementations like this one can leak keys through timing. Use hardware AES or a vetted library.

---

[⬅ Chapter 11: Decryption](11-decryption.md) | Next: [Glossary and references ➡](glossary.md)
