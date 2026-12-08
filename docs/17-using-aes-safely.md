# Chapter 17: Using AES Safely in the Real World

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

Encrypting every block on its own leaks every repeated block. [Chapter 12](12-modes-and-ecb.md) implements ECB and shows a picture whose outline survives encryption.

### CBC (Cipher Block Chaining)

Each block is XORed with the previous ciphertext block, so equal blocks encrypt differently. CBC needs a random IV and **padding**, and careless handling of padding errors has led to real attacks. [Chapter 13](13-cbc-and-padding.md) implements it.

### CTR (Counter mode)

AES encrypts a counter to make a keystream that is XORed with the message: no padding, but a nonce must **never** be reused with the same key. [Chapter 14](14-ctr.md) implements it and shows what a reused nonce gives away.

### GCM and other AEAD modes: what you should actually use

None of the modes above detects **tampering**: an attacker can change `$100` into `$900` without the key. **Authenticated encryption** (AEAD) adds a tag that detects every change. [Chapter 15](15-gcm.md) implements AES-GCM, the most widely used one, and compares it with AES-GCM-SIV, AES-CCM and ChaCha20-Poly1305.

**Rule of thumb: use an AEAD mode, never raw ECB, CBC or CTR, unless you really know why.**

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

1. Pick one of the libraries above and find its AES-GCM interface. Where does it take the nonce, how long is the tag, and what happens when the tag doesn't match?

## Key takeaways

- AES is a building block, not a complete solution. Use an **authenticated mode** like AES-GCM.
- Never reuse a nonce with the same key; never use ECB for real data.
- Table-based implementations like this one can leak keys through timing. Use hardware AES or a vetted library.

---

[⬅ Chapter 15: GCM](15-gcm.md) | Next: [Glossary and references ➡](glossary.md)
