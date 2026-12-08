# Chapter 15: GCM: Authenticated Encryption

> **Goals:** understand why encryption alone is not enough, add an authentication tag that detects any change to a message, compute that tag with arithmetic in GF(2¹²⁸), and see why GCM is the AES mode you should actually use.

## Encryption is not integrity

Chapters 13 and 14 ended with the same uncomfortable demo: without knowing the key, an attacker changed `$100` into `$900` in an encrypted payment order. In CBC that garbled the block before it; in CTR there was no trace at all. Encryption hides what a message says. It does not stop anybody from **changing** it.

> 💡 **Everyday picture: a sealed envelope vs. a tamper-evident seal.** Encryption is an opaque envelope: nobody can read the letter. Authentication is the tamper-evident seal: if anybody opens or alters it, the recipient notices. You want both.

What's missing is a short **tag**, computed from the key and the ciphertext and sent along with it. The receiver recomputes the tag and rejects the message if it doesn't match. Without the key, an attacker has only a negligible probability of forging a valid tag for a modified message, so tampering is detected with overwhelming probability. A mode that encrypts and authenticates at once is called **authenticated encryption**, or **AEAD** (authenticated encryption with associated data).

## Associated data: what is protected but not hidden

Real messages often have parts that must stay readable, but must not be changed: a packet header with the recipient's address, a database record's ID, a file's version number. GCM takes these as **associated data (A)**: it isn't encrypted, but it is included in the tag. Moving a valid ciphertext into a different record, or changing the header, is detected just like a change to the ciphertext.

## GCM in one picture

**Galois/Counter Mode (GCM)**, standardised in [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), is two things side by side:

1. **CTR mode** ([chapter 14](14-ctr.md)) encrypts the message, with counter blocks that start right after a block called J0.
2. **GHASH** mixes the associated data, the ciphertext and their lengths into one 16-byte value, using a secret **hash key** H. XORing it with `AES(K, J0)` gives the tag.

![GCM: counter blocks J0 + 1, J0 + 2, ... encrypt the message as in CTR; GHASH multiplies A, C1, C2 and the lengths into a running value by H, and the result XORed with AES(K, J0) is the tag](images/mode-gcm.svg)

Step by step, for the recommended 12-byte IV:

```
H     = AES(K, 0000...00)               the hash key: one AES call per key
J0    = IV ‖ 00000001                   the first counter block
C     = CTR encryption of P with counter blocks J0 + 1, J0 + 2, ...
S     = GHASH_H(A, C)
tag   = S ⊕ AES(K, J0)
```

Only the last 4 bytes (32 bits) of the counter block count up, so `J0 + 1` is `IV ‖ 00000002`. A message can therefore have at most 2³² − 2 blocks, about 64 GiB. Other IV lengths are allowed too: then J0 is computed by putting the IV through GHASH.

## GHASH: a polynomial in GF(2¹²⁸)

GHASH processes 16-byte blocks. The associated data and the ciphertext are each padded with zeros to whole blocks, and a last block holds their lengths in bits (8 bytes each). Starting from `Y = 0`, every block X is folded in with

```
Y = (Y ⊕ X) • H
```

where `•` is multiplication in the finite field **GF(2¹²⁸)**. For three blocks X1, X2, X3 the result is `X1•H³ ⊕ X2•H² ⊕ X3•H`: a polynomial whose coefficients are the message blocks, evaluated at the secret point H. Change any block and the result changes unpredictably for anyone who does not know H.

### The same arithmetic as chapter 4, with 128 bits

GF(2¹²⁸) works exactly like the GF(2⁸) of [chapter 4](04-finite-field-math.md), only with 128-bit numbers:

| | GF(2⁸) in AES | GF(2¹²⁸) in GCM |
|---|---|---|
| Elements | bytes: polynomials of degree < 8 | 16-byte blocks: polynomials of degree < 128 |
| Addition | XOR | XOR |
| Reduction polynomial | x⁸ + x⁴ + x³ + x + 1 | x¹²⁸ + x⁷ + x² + x + 1 |
| Multiply by x | shift left, XOR `1b` if a bit fell off | shift **right**, XOR `e1` into byte 0 if a bit fell off |

The one surprise is the direction. GCM stores the coefficient of **x⁰** in the **highest** bit of byte 0 and the coefficient of x¹²⁷ in the lowest bit of byte 15: the bits are "reflected". Multiplying by x moves every coefficient one place towards x¹²⁷, which in this order is a shift to the right. The bit that falls off the end is an x¹²⁸, which is replaced by x⁷ + x² + x + 1: the bits for x⁰, x¹, x² and x⁷ in byte 0, `1110 0001` = `e1`.

#### Example: x¹²⁷ • x

The element x¹²⁷ is the block `00 00 ... 00 01` (only the last bit set), and x is `40 00 ... 00` (the second bit). Their product x¹²⁸ shifts the 1 off the end, so it is reduced:

```
x¹²⁷ • x = x¹²⁸ = x⁷ + x² + x + 1 = e1 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

Multiplying two arbitrary elements is the "Russian peasant" loop of `gf_mul()` again: for every set bit of one factor, add (XOR) the other factor times the matching power of x, which you get by repeated "multiply by x".

### Worked example: GCM test case 2

The GCM specification's test case 2 uses the all-zero key, the all-zero 12-byte IV and one block of zero plaintext, so every step is easy to follow:

```
H          = AES(0, 0^128)                  66e94bd4ef8a2c3b884cfa59ca342b2e
J0         = 000000000000000000000000 00000001
AES(K, J0)                                  58e2fccefa7e3061367f1d57a4e7455a
C1         = 0^128 ⊕ AES(K, J0 + 1)         0388dace60b6a392f328c2b971b2fe78

GHASH (no associated data):
Y1 = C1 • H                                 5e2ec746917062882c85b0685353deb7
lengths    = 0 bits of A, 128 bits of C     0000000000000000 0000000000000080
Y2 = (Y1 ⊕ lengths) • H                     f38cbb1ad69223dcc3457ae5b6b0f885

tag = Y2 ⊕ AES(K, J0)                       ab6e47d42cec13bdf53a67b21257bddf
```

The test `test_gcm()` in [tests/test_modes.c](../tests/test_modes.c) checks this and four more test cases: an empty message, 60 bytes with associated data, a 60-byte IV and AES-256.

## Decryption: check first, then decrypt

The receiver recomputes the tag from the received A and C and compares it with the received tag. Two details matter:

- **Check before decrypting, and never release unverified plaintext.** `aes_gcm_decrypt()` computes the tag over the ciphertext first and only decrypts if it matches. On a mismatch it returns `AES_ERROR_AUTHENTICATION_FAILED` and leaves the output buffer untouched. The padding oracle of [chapter 13](13-cbc-and-padding.md#padding-oracle-attacks-why-the-check-matters) can't happen: a modified ciphertext is never decrypted at all.
- **Compare in constant time.** A comparison that stops at the first wrong byte (like `memcmp`) takes slightly longer for each correct leading byte. By measuring that, an attacker could find a valid tag byte by byte. The code XORs all 16 byte pairs together and only then looks at the result.

### Example: the $900 attack, caught

`./build/aes_modes gcm` encrypts the payment order with the header `invoice #42` as associated data, then tries the attacks from the previous chapters:

```
unchanged:        "Pay to: Bob HallAmount:  $100.00"
$100 -> $900:     Authentication failed: the message or its tag was modified
other header:     Authentication failed: the message or its tag was modified
```

## Nonces in GCM: even more important

GCM uses CTR mode, so a repeated IV leaks the XOR of two plaintexts, as in [chapter 14](14-ctr.md#the-one-rule-never-reuse-a-nonce). For GCM it's worse: two tags computed with the same H and the same `AES(K, J0)` let an attacker set up an equation whose solution is H (the "forbidden attack", Antoine Joux, 2006). Knowing H, they can compute valid tags for messages of their choice, and the authentication is gone for every message with that key.

The rules from SP 800-38D:

- Use **12-byte IVs**, and never repeat one with the same key.
- A message counter is the safest IV. If IVs are random, encrypt at most 2³² messages across all devices and processes sharing that key, so a repeat stays extremely unlikely.
- Keep the full 16-byte tag. Shorter tags are allowed (down to 12 bytes, and less for special cases), but each byte removed makes forging easier.

If nonce reuse can't be ruled out (for example on devices without a reliable counter), **AES-GCM-SIV** ([RFC 8452](https://www.rfc-editor.org/rfc/rfc8452)) is a variant that degrades gracefully: a repeated nonce only reveals that the same message was sent twice.

## In the code

[src/mode_gcm.c](../src/mode_gcm.c) follows SP 800-38D. The heart is `gf128_mul()`, the GF(2¹²⁸) multiplication:

```c
for (size_t i = 0; i < 128; i++)
{
    // If bit i of x (the coefficient of x^i) is set, add v = y * x^i to the product.
    const uint8_t bit  = (uint8_t)((x[i / 8] >> (7 - (i % 8))) & 1);
    const uint8_t mask = (uint8_t)(0U - bit); // 0xff if the bit is set, 0x00 if not
    for (size_t j = 0; j < AES_BLOCK_SIZE; j++)
        z[j] ^= v[j] & mask;

    // v = v * x: shift right by one bit; reduce if the x^127 coefficient fell off.
    const uint8_t carry = (uint8_t)(0U - (v[AES_BLOCK_SIZE - 1] & 1U));
    for (size_t j = AES_BLOCK_SIZE - 1; j > 0; j--)
        v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
    v[0] = (uint8_t)((v[0] >> 1) ^ (GF128_REDUCTION & carry));
}
```

Notice the masks: instead of `if (bit) z ^= v;` the code ANDs v with `0xff` or `0x00`. The work done is the same whatever H is, so the time taken doesn't give H away. [Chapter 16](16-constant-time.md) explains this technique in detail and applies it to the AES S-box.

`ghash_update()` folds blocks into GHASH, `gcm_setup()` computes H and J0, and the CTR part reuses `ctr_xor_keystream()` from chapter 14 with a counter width of 4 bytes. The public functions are:

```c
aes_error_t aes_gcm_encrypt(const aes_context_t* ctx, const uint8_t* iv, size_t iv_length,
                            const uint8_t* aad, size_t aad_length,
                            const uint8_t* plaintext, uint8_t* ciphertext, size_t length,
                            uint8_t tag[AES_GCM_TAG_SIZE]);

aes_error_t aes_gcm_decrypt(const aes_context_t* ctx, const uint8_t* iv, size_t iv_length,
                            const uint8_t* aad, size_t aad_length,
                            const uint8_t* ciphertext, uint8_t* plaintext, size_t length,
                            const uint8_t tag[AES_GCM_TAG_SIZE]);
```

> [!NOTE]
> This bit-by-bit multiplication needs 128 rounds of shifts and XORs per block, which is slow. Fast implementations use precomputed tables of multiples of H (which brings back the cache-timing problem of [chapter 16](16-constant-time.md)) or the CPU's carry-less multiplication instruction (`PCLMULQDQ` on x86, `PMULL` on ARM), which does it in constant time.

## Other authenticated modes

- **AES-GCM**: the most widely used AEAD mode, e.g. in TLS, SSH and IPsec.
- **AES-GCM-SIV**: like GCM, but much more forgiving if a nonce is accidentally reused.
- **AES-CCM**: CTR plus a CBC-based MAC, common in embedded and wireless protocols (Bluetooth, Zigbee).
- **ChaCha20-Poly1305**: a non-AES alternative, fast in software on processors without AES instructions.
- **Encrypt-then-MAC**: CBC or CTR followed by a separate MAC such as HMAC over the ciphertext, with a second key. Secure when done exactly in that order, but easy to get wrong; AEAD modes do it for you.

**Rule of thumb: use an AEAD mode, never raw ECB, CBC or CTR, unless you really know why.**

## Try it yourself

1. Run `./build/aes_modes gcm`. Then change the IV in the demo by one bit before decrypting. What happens, and why?
2. Use the GF(2¹²⁸) rules by hand: what is `x • x` (the block `40 00 ... 00` times itself)? And `x¹²⁷ • x²`?
3. In test case 2, check by XORing the hex values that `tag = Y2 ⊕ AES(K, J0)`.
4. Encrypt a message with GCM and an **empty** plaintext but some associated data. What is the ciphertext? What does the tag protect now?
5. Why does `aes_gcm_decrypt()` compute the tag over the **ciphertext**, not the plaintext? (Hint: what would it have to do before it could check a tag over the plaintext?)

## Key takeaways

- Encryption alone doesn't stop an attacker from **changing** a message. **Authenticated encryption** adds a tag that detects tampering with overwhelming probability.
- **GCM** = CTR encryption + **GHASH**, a polynomial in GF(2¹²⁸) evaluated at the hash key H = AES(K, 0).
- **Associated data** is authenticated but not encrypted.
- Decryption checks the tag first, in constant time, and never releases plaintext from a modified message.
- A repeated IV in GCM leaks the plaintext XOR **and** the hash key: never reuse one.

---

[⬅ Chapter 14: CTR mode](14-ctr.md) | Next: [Chapter 16: Constant-time AES ➡](16-constant-time.md)
