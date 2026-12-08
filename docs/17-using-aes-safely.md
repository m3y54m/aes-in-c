# Chapter 17: Using AES Safely in the Real World

> **Goals:** put the pieces of the course together into a checklist for encrypting real data, see what a complete encrypted message looks like, and know what still separates this teaching code from a library you can trust with real secrets.

## What the course has built

AES itself, in chapters 1 to 11, encrypts exactly **one 16-byte block**. Chapters 12 to 16 added what a real system needs around it:

| Problem | Solution | Chapter |
|---------|----------|---------|
| Messages are longer than 16 bytes | A **mode of operation**; ECB is the naive one and leaks patterns | [12](12-modes-and-ecb.md) |
| Equal blocks and equal messages must look different | Chaining and a random **IV** (CBC), or a counter and a **nonce** (CTR) | [13](13-cbc-and-padding.md), [14](14-ctr.md) |
| Messages aren't a whole number of blocks | **Padding** (CBC), or a stream mode that doesn't need it (CTR) | [13](13-cbc-and-padding.md), [14](14-ctr.md) |
| Attackers can change ciphertext | **Authenticated encryption**: a tag checked before decrypting (GCM) | [15](15-gcm.md) |
| Timing and caches can leak the key | Code written to avoid secret-dependent branches and lookups, then checked; not a guarantee by itself | [16](16-constant-time.md) |

## The checklist

1. **Use an AEAD mode**, such as AES-GCM. Never raw ECB, CBC or CTR unless you really know why.
2. **Never reuse a nonce** with the same key. Prefer a message counter; with random 12-byte GCM nonces, encrypt at most 2³² messages across all devices and processes sharing that key.
3. **Check the tag before using any decrypted data**, and treat every failure the same way: reject the message, without saying why.
4. **Generate keys with a cryptographically secure random number generator** (`getrandom()` on Linux, `BCryptGenRandom` on Windows, `arc4random_buf()` on the BSDs and macOS), never with `rand()`. To derive a key from a password, use a password-hashing function such as Argon2, scrypt or PBKDF2.
5. **Keep keys out of memory, logs and source code** when they aren't needed: wipe them (this code's `aes_clear()`, noting that C memory wiping is best-effort and cannot guarantee every copy in registers or compiler temporaries is gone), and store long-term keys in a key store or hardware module.
6. **Use a constant-time implementation**: hardware AES instructions, or a vetted library that has been checked for side channels.

### Example: what a sealed message looks like

Putting rules 1 to 3 together, an encrypted message that's safe to store or send carries everything the receiver needs except the key:

```
┌─────────────┬──────────────────────┬────────────────────────┬──────────────┐
│   header    │  nonce (12 bytes)    │ ciphertext (= length   │ tag          │
│ (plaintext) │  new for every       │ of the plaintext)      │ (16 bytes)   │
│             │  message             │                        │              │
└─────────────┴──────────────────────┴────────────────────────┴──────────────┘
  authenticated   authenticated         encrypted and            checked first
  as AAD          through J0            authenticated
```

With this project's API that's one call each way (for learning only; see below):

```c
aes_gcm_encrypt(&ctx, nonce, 12, header, header_length, plaintext, ciphertext, length, tag);

if (aes_gcm_decrypt(&ctx, nonce, 12, header, header_length, ciphertext, plaintext, length, tag) != AES_SUCCESS)
    return reject_message(); // don't look at plaintext, don't say what was wrong
```

Nothing in this layout is secret except the key. An attacker can read the header, the nonce and the length, and can alter any byte of it, but tampering is detected with overwhelming probability when the tag is checked.

## Choosing a key size

**AES-128 is secure today**: the best known attacks are only marginally faster than trying all 2¹²⁸ keys ([chapter 10](10-encryption.md#how-many-rounds-are-enough)). **AES-256** does 14 rounds instead of 10, so it generally takes more time, though not by a fixed percentage, and offers a larger margin, including against future quantum computers: Grover's algorithm would roughly halve the effective key length, leaving AES-256 with about 128 bits of security. Many standards now ask for AES-256 for long-term secrets.

## Why not use this repository for real data?

Every function in this project is tested against the official test vectors, but correct output is only the first requirement. This code:

- **leaks through timing by default**: the readable table-based S-box is the default; the constant-time build is slow and has not been checked with dudect or similar tools ([chapter 16](16-constant-time.md));
- **has an easy-to-misuse API**: nothing stops a caller from reusing a nonce, choosing a predictable CBC IV, or using ECB;
- **is not audited**: production libraries have been reviewed by experts, fuzzed and attacked for years;
- **is slow**: it doesn't use hardware AES instructions or carry-less multiplication.

Use one of these instead:

| Library | Notes |
|---------|-------|
| [libsodium](https://doc.libsodium.org/) | Easy, hard-to-misuse API (AES-256-GCM and XChaCha20-Poly1305) |
| [OpenSSL](https://www.openssl.org/) / [BoringSSL](https://boringssl.googlesource.com/boringssl/) | Use the high-level `EVP_` AEAD interfaces |
| [Mbed TLS](https://www.trustedfirmware.org/projects/mbed-tls/) | Popular on embedded systems |
| Your platform | Windows CNG, Apple CryptoKit, Java `javax.crypto`, Python `cryptography`, Go `crypto/cipher`, ... |

## Try it yourself

1. Pick one of the libraries above and find its AES-GCM interface. Where does it take the nonce, how long is the tag, and what happens when the tag doesn't match?
2. Encrypt a message with that library and decrypt it with `aes_gcm_decrypt()` from this project (or the other way round). Both follow SP 800-38D, so they must agree.
3. Design the nonces for a program that encrypts log records on a device that may lose power at any moment. How do you make sure a nonce is never used twice after a restart?

## Key takeaways

- AES is a building block, not a complete solution. Use an **authenticated mode** like AES-GCM, with a **fresh nonce** for every message.
- Keys come from a secure random number generator or a password-hashing function, and are wiped when no longer needed.
- Correct output isn't enough: real implementations must be constant time, hard to misuse and reviewed. Use a vetted library for real data.

---

[⬅ Chapter 16: Constant-time AES](16-constant-time.md) | Next: [Glossary and references ➡](glossary.md)
