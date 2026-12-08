# Chapter 1: Cryptography Basics

> **Goals:** understand what a cipher does, what a key is, what makes a *block cipher* special, and the two design goals (*confusion* and *diffusion*) that every step of AES serves.

## What is cryptography?

Serge Vaudenay, in his book *A Classical Introduction to Cryptography*, writes:

> *Cryptography is the science of information and communication security.*

Its oldest job is **confidentiality**: letting two people talk over a channel that others can listen to, without the listeners understanding the message. A **cipher** does this by transforming a readable message into an unreadable one:

```mermaid
flowchart LR
    P["Plaintext<br/>'attack at dawn'"] --> E["Encrypt"]
    K1(["Key"]) --> E
    E --> C["Ciphertext<br/>e7c4a19b..., illustrative"]
    C --> D["Decrypt"]
    K2(["Same key"]) --> D
    D --> P2["Plaintext<br/>'attack at dawn'"]
```

- **Plaintext:** the original, readable data.
- **Ciphertext:** the scrambled output.
- **Key:** a secret value that controls the scrambling. Without the key, decrypting should be practically impossible.

The ciphertext in the picture is illustrative. It is not the AES encryption of "attack at dawn". The first real ciphertext in this course is the FIPS-197 vector under [Try it yourself](#try-it-yourself).

## Kerckhoffs's principle: the algorithm is not the secret

In 1883 Auguste Kerckhoffs stated that a cipher must stay secure **even if everything about it, except the key, is public**. AES follows this principle completely: the algorithm is published as a standard and you are about to learn every detail of it. The key is the only secret (though security also depends on using a strong algorithm and implementing and using it properly).

> 💡 **Everyday picture: a combination lock.** Everybody knows how a combination lock works: you can buy the same model, take it apart and study the mechanism. That doesn't help you open *my* lock, because you don't know *my* combination. AES is the lock design; the key is the combination.

This is also why the *key size* matters so much. Think of a phone PIN:

| Secret | Possible values | Time to try them all at 1 guess per second |
|--------|-----------------|---------------------|
| 4-digit PIN | 10⁴ = 10,000 | under 3 hours |
| 40-bit key | 2⁴⁰ ≈ 10¹² | about 35,000 years |
| 128-bit AES key | 2¹²⁸ ≈ 3.4 × 10³⁸ | (see below) |

**Every extra bit doubles the number of keys.** AES-128 has 2¹²⁸ possible keys. Trying them all (a *brute-force attack*) at a billion billion (10¹⁸) keys per second would still take about 10¹³ years, roughly a thousand times the age of the universe.

## Symmetric and asymmetric ciphers

| | Symmetric (secret-key) | Asymmetric (public-key) |
|--|--|--|
| Keys | One shared secret key for both directions | A public/private pair. Who uses which key depends on the job |
| Examples | **AES**, ChaCha20, DES (obsolete) | RSA; elliptic curves (signatures and key agreement, not a cipher by themselves) |
| Speed | Very fast | Much slower |
| Typical use | Encrypting the actual data | Agreeing a symmetric key, signatures, and sometimes encrypting a short value |

> 💡 **Everyday picture.** A symmetric cipher is a **lockbox with two copies of the same key**: you and your friend can both lock and unlock it, but you first have to get a key copy to your friend somehow. Public-key *encryption* is like handing out **open padlocks**: anyone can snap one shut on a box addressed to you, but only you have the key that opens them. That picture is not the whole of public-key cryptography. A signature runs the other way: the private key signs, and anyone with the public key checks it. Key agreement lets two parties build a shared secret without either one encrypting it.

In practice they work together: when you open an `https://` web page, public-key cryptography is used to agree on a fresh secret key, and then **AES** (or ChaCha20) encrypts the traffic.

## Block ciphers and stream ciphers

A **stream cipher** encrypts data one bit or byte at a time. A **block cipher** encrypts fixed-size chunks called **blocks**.

AES is a block cipher with a block size of **128 bits (16 bytes)**. One call to AES turns exactly 16 bytes of plaintext into exactly 16 bytes of ciphertext:

```
AES_Encrypt(key, 16-byte block) -> 16-byte block
AES_Decrypt(key, 16-byte block) -> 16-byte block
```

The name says it all: the block is the cipher's **indivisible unit**. AES does not encrypt the 16 bytes one after another; it mixes them all together, so every bit of the ciphertext block depends on every bit of the plaintext block (see [confusion and diffusion](#confusion-and-diffusion) below). That is why you cannot encrypt only part of a block, and why a one-byte change does not stay in one byte of the ciphertext. A stream cipher is different: each output byte is just the matching input byte XORed with the next byte of a keystream generated from a key and a nonce (or other initial state), so it can stop after any byte. The same key and nonce must not be used twice: that reuses the keystream.

Encrypting longer messages requires a **mode of operation** that applies the block cipher many times in a careful way. That is the topic of [chapter 12](12-modes-and-ecb.md) and the chapters after it.

A useful mental model: for a fixed key, a block cipher is a giant **lookup table** with 2¹²⁸ entries that maps every possible 16-byte block to a different 16-byte block, in an order that looks completely random. Each key selects a different table. Of course nobody can store such a table; AES computes the entry you need on the fly.

### Example: a toy block cipher with 2-bit blocks

Imagine a cipher whose blocks are only 2 bits long. There are just 4 possible blocks: `00`, `01`, `10`, `11`. A "block cipher" is then nothing more than a **shuffle of these 4 values**, and the key decides which shuffle:

| Plaintext | Key A | Key B | Key C |
|-----------|-------|-------|-------|
| `00` | `10` | `01` | `11` |
| `01` | `00` | `11` | `10` |
| `10` | `11` | `00` | `00` |
| `11` | `01` | `10` | `01` |

Each column is a permutation: no two plaintexts share a ciphertext, so decryption is just reading the table backwards. There are only 4! = 24 possible shuffles, so this toy is trivially breakable. AES is the same idea for 16-byte blocks: a key-selected shuffle of 2¹²⁸ values, where even writing down one shuffle is impossible, so it has to be *computed*. The rest of this course is about how AES computes its shuffle.

![A toy block cipher on 2-bit blocks: each key shuffles the four possible blocks differently](images/toy-block-cipher.svg)

## Why simple ciphers fail

**Caesar / ROT13** replaces each letter with the letter a fixed distance down the alphabet, e.g. with a shift of 3, `HELLO` becomes `KHOOR`. There are only 25 possible keys, and since `e` is the most common letter in English, the most common letter in the ciphertext gives the key away (*frequency analysis*).

**XOR with a short repeating key** looks more modern:

```
plaintext   41 54 54 41 43 4b   ("ATTACK")
key         5a 3c 5a 3c 5a 3c   (repeating 2-byte key)
ciphertext  1b 68 0e 7d 19 77
```

But it has two fatal weaknesses:

1. **Patterns survive.** Equal plaintext bytes in the same key position give equal ciphertext bytes.
2. **It is linear.** If an attacker knows (or guesses) some plaintext, `ciphertext ⊕ plaintext` reveals the key directly. Guessing that the message starts with `AT`: `1b ⊕ 41 = 5a` and `68 ⊕ 54 = 3c`. That's the whole key, and now every other byte can be decrypted.

## Confusion and diffusion

In 1949 Claude Shannon described the two properties a good cipher needs to defeat attacks like these:

- **Confusion:** the relationship between the key and the ciphertext should be as complicated as possible. No simple (for example, linear) equation should connect them.
- **Diffusion:** every bit of the plaintext should influence many bits of the ciphertext, so that patterns in the plaintext are smeared out over the whole block.

A good block cipher shows the **avalanche effect**: flipping a single input bit changes, on average, **half** of the output bits, in a way that looks random.

> 💡 **Everyday picture: kneading dough.** Put one drop of food colouring on a lump of dough.
> - **Diffusion** is the kneading: fold, stretch, fold again, and after a few rounds the colour has spread through the *whole* lump. You can no longer point at "where the drop was".
> - **Confusion** is like a secret recipe that changes *how* each fold is done in a complicated way, so that even watching the result you can't work backwards to the recipe.
>
> AES does the same to bits: every round "folds" the block, and after a few rounds one changed input bit has spread through it. On average about half of the 128 output bits flip, not necessarily every bit.

Compare with the Caesar cipher: change one letter of the plaintext, `HELLO` → `HELLP`, and exactly one letter of the ciphertext changes, `KHOOR` → `KHOOS`. No diffusion at all, so the ciphertext leaks the structure of the message. With AES, changing a single bit of a 16-byte block scrambles the ciphertext: about half the bits flip, so the block no longer looks related to the original (see "Try it yourself" below).

Each step of AES has a specific job in reaching these goals. You will meet them one by one:

| AES step | Main job |
|----------|----------|
| SubBytes ([ch. 5](05-subbytes.md)) | Confusion (non-linearity) |
| ShiftRows ([ch. 6](06-shiftrows.md)) | Diffusion between columns |
| MixColumns ([ch. 7](07-mixcolumns.md)) | Diffusion inside a column |
| AddRoundKey ([ch. 8](08-addroundkey.md)) | Mixing in the secret key |

Repeating these simple steps for 10 to 14 rounds builds a function that is extremely hard to analyse.

## A note on the law

Cryptography has a long history of legal restrictions. Strong encryption was once classified as a munition in the United States, and some countries still restrict its use or export. See the Wikipedia section on [legal issues involving cryptography](https://en.wikipedia.org/wiki/Cryptography#Legal_issues) if this matters where you live.

## Try it yourself

After [building the project](../README.md#quick-start), see the avalanche effect in action. These two plaintexts differ in only the very last bit (`...34` versus `...35`):

```sh
./build/aes_trace 2b7e151628aed2a6abf7158809cf4f3c 3243f6a8885a308d313198a2e0370734 | grep Ciphertext
./build/aes_trace 2b7e151628aed2a6abf7158809cf4f3c 3243f6a8885a308d313198a2e0370735 | grep Ciphertext
```

```
Ciphertext: 3925841d02dc09fbdc118597196a0b32
Ciphertext: 30a25d6a5c95dde2390758b150ff7038
```

Exactly 64 of the 128 output bits are different. Try changing one bit of the *key* instead.

The same works with readable text. `xxd -p` turns text into hex. The key is the 16 characters `Thats my Kung Fu`, and the two messages differ in one letter: `o` (`0x6f` = `0110 1111`) vs `n` (`0x6e` = `0110 1110`), which is a single bit:

```sh
KEY=$(printf 'Thats my Kung Fu' | xxd -p)
./build/aes_trace $KEY $(printf 'Two One Nine Two' | xxd -p) | grep Ciphertext
./build/aes_trace $KEY $(printf 'Two One Nine Twn' | xxd -p) | grep Ciphertext
```

```
Ciphertext: 29c3505f571420f6402299b31a02d73a
Ciphertext: 15546cf6783838b7ab56435fb74ab546
```

One bit of difference in, a completely different block out. Nothing in the second ciphertext hints that the two messages were almost identical.

![The two ciphertexts as 128-bit grids, with the 64 bits that differ marked in red](images/avalanche.svg)

## Key takeaways

- A cipher turns plaintext into ciphertext under the control of a secret key; only the key is secret.
- AES is a **symmetric block cipher**: one shared key, 16-byte blocks.
- Good ciphers provide **confusion** and **diffusion**, giving the **avalanche effect**.

---

[⬅ Course overview](README.md) | Next: [Chapter 2: AES at a glance ➡](02-aes-at-a-glance.md)
