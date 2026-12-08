# Glossary and References

## Glossary

| Term | Meaning | Chapter |
|------|---------|---------|
| **AddRoundKey** | XOR of the state with the current round key. The only step that uses the key. | [8](08-addroundkey.md) |
| **AEAD** | Authenticated Encryption with Associated Data: encryption plus a tag that detects tampering (e.g. AES-GCM). | [15](15-gcm.md) |
| **Associated data** | Data that an AEAD mode authenticates but does not encrypt, such as a header. | [15](15-gcm.md) |
| **Affine transformation** | A linear transformation followed by adding a constant. The second half of the S-box construction. | [5](05-subbytes.md) |
| **Avalanche effect** | Changing one input bit changes about half of the output bits. | [1](01-cryptography-basics.md) |
| **Block** | The fixed-size unit a block cipher works on. 128 bits (16 bytes) for AES. | [1](01-cryptography-basics.md) |
| **Block cipher** | A cipher that encrypts fixed-size blocks. AES is one. | [1](01-cryptography-basics.md) |
| **Branch number** | The minimum number of non-zero bytes in the input plus output of a linear map. 5 for MixColumns (the maximum). | [7](07-mixcolumns.md) |
| **CBC** | Cipher Block Chaining mode: each plaintext block is XORed with the previous ciphertext block before encryption. | [13](13-cbc-and-padding.md) |
| **Byte** | 8 bits; a value from `0x00` to `0xff`. Also an element of GF(2⁸). | [3](03-bytes-and-the-state.md) |
| **Cache line** | The unit (usually 64 bytes) in which a CPU moves memory into its cache; which lines are cached can leak table indices. | [16](16-constant-time.md) |
| **Ciphertext** | The encrypted output. | [1](01-cryptography-basics.md) |
| **Confusion** | Making the relationship between key and ciphertext complex. Provided by SubBytes. | [1](01-cryptography-basics.md) |
| **Constant-time code** | Code whose branches, memory addresses and instruction timings never depend on secret data. | [16](16-constant-time.md) |
| **CTR** | Counter mode: AES encrypts a counter to make a keystream that is XORed with the message. | [14](14-ctr.md) |
| **Diffusion** | Spreading the influence of each input bit over the whole output. Provided by ShiftRows and MixColumns. | [1](01-cryptography-basics.md) |
| **ECB** | Electronic Codebook mode: every block encrypted on its own. Leaks repeated blocks; never use it for real data. | [12](12-modes-and-ecb.md) |
| **Expanded key / key schedule** | All round keys concatenated: 176, 208 or 240 bytes. | [9](09-key-expansion.md) |
| **FIPS-197** | The official AES standard published by NIST. | [2](02-aes-at-a-glance.md) |
| **GCM** | Galois/Counter Mode: CTR encryption plus a GHASH tag. The AES mode to use. | [15](15-gcm.md) |
| **GF(2¹²⁸)** | The field of 128-bit polynomials modulo `x¹²⁸+x⁷+x²+x+1`, used by GHASH (with reflected bit order). | [15](15-gcm.md) |
| **GF(2⁸)** | The finite field with 256 elements used by AES. Addition is XOR, multiplication is polynomial multiplication modulo `x⁸+x⁴+x³+x+1`. | [4](04-finite-field-math.md) |
| **GHASH** | GCM's hash: XOR in each block and multiply by the hash key H in GF(2¹²⁸). | [15](15-gcm.md) |
| **IV / nonce** | A value that must be unique (and for some modes unpredictable) for every encryption with the same key. | [13](13-cbc-and-padding.md), [14](14-ctr.md) |
| **Keystream** | Pseudo-random bytes that a stream cipher (or CTR mode) XORs with the message. | [14](14-ctr.md) |
| **Key context** | An expanded key kept in memory so many blocks can be encrypted without repeating the key expansion. | [12](12-modes-and-ecb.md) |
| **Key whitening** | XORing key material before the first and after the last operation. | [8](08-addroundkey.md) |
| **Mode of operation** | A recipe for using a block cipher on messages of any length: ECB, CBC, CTR, GCM, ... | [12](12-modes-and-ecb.md) |
| **Mask** | A value that is all zeros or all ones, used with AND to replace an `if` on secret data. | [16](16-constant-time.md) |
| **MixColumns** | Multiplication of each column by a fixed matrix in GF(2⁸). | [7](07-mixcolumns.md) |
| **Nb, Nk, Nr** | Block length in words (4), key length in words (4/6/8), number of rounds (10/12/14). | [2](02-aes-at-a-glance.md) |
| **Padding** | Bytes added to a message so it fills a whole number of blocks; PKCS#7 adds n bytes of value n. | [13](13-cbc-and-padding.md) |
| **Padding oracle** | Anything that tells an attacker whether a modified ciphertext has valid padding; enough to decrypt CBC messages. | [13](13-cbc-and-padding.md) |
| **Plaintext** | The original, readable data. | [1](01-cryptography-basics.md) |
| **Rcon** | Round constants `01, 02, 04, ..., 1b, 36` (powers of `{02}`) used in the key expansion. | [9](09-key-expansion.md) |
| **Rijndael** | The algorithm by Daemen and Rijmen that became AES. | [2](02-aes-at-a-glance.md) |
| **Round** | One application of SubBytes, ShiftRows, MixColumns and AddRoundKey. | [2](02-aes-at-a-glance.md) |
| **Round key** | The 16-byte key used by AddRoundKey in one round. | [9](09-key-expansion.md) |
| **RotWord** | Rotates a 4-byte word one byte to the left. Used in the key expansion. | [9](09-key-expansion.md) |
| **S-box** | The 256-entry substitution table used by SubBytes and SubWord. | [5](05-subbytes.md) |
| **ShiftRows** | Rotates row `r` of the state left by `r` positions. | [6](06-shiftrows.md) |
| **Side-channel attack** | Recovering secrets from timing, power use, cache behaviour, etc., instead of from the math. | [16](16-constant-time.md) |
| **SPN** | Substitution-permutation network: the cipher structure AES uses. | [2](02-aes-at-a-glance.md) |
| **State** | The 4×4 byte grid that AES transforms, filled column by column. | [3](03-bytes-and-the-state.md) |
| **SubBytes** | Replaces each state byte with its S-box value. | [5](05-subbytes.md) |
| **SubWord** | Applies the S-box to each byte of a 4-byte word. Used in the key expansion. | [9](09-key-expansion.md) |
| **Tag** | A short value sent with a message that proves it was not changed; checked before decrypting. | [15](15-gcm.md) |
| **Word** | 4 bytes (32 bits); one column of the state. | [3](03-bytes-and-the-state.md) |
| **xtime** | Multiplication by `{02}` in GF(2⁸): shift left, then XOR `0x1b` if the top bit was set. | [4](04-finite-field-math.md) |
| **XOR (⊕)** | Exclusive or. Addition in GF(2⁸). | [3](03-bytes-and-the-state.md) |

## References

### The standard

- NIST, [FIPS-197: Advanced Encryption Standard (AES)](https://csrc.nist.gov/pubs/fips/197/final). The definitive description. Appendix A has key expansion examples, Appendix B the round-by-round trace that `aes_trace` reproduces, Appendix C the test vectors used in [tests/test_aes.c](../tests/test_aes.c).
- NIST, [SP 800-38A: Recommendation for Block Cipher Modes of Operation](https://csrc.nist.gov/pubs/sp/800/38/a/final). ECB, CBC, CFB, OFB and CTR. Appendix F has the test vectors used in [tests/test_modes.c](../tests/test_modes.c).
- NIST, [SP 800-38A Addendum: Three Variants of Ciphertext Stealing for CBC Mode](https://csrc.nist.gov/pubs/sp/800/38/a/sup/final). CBC without padding.
- NIST, [SP 800-38D: Galois/Counter Mode (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final). GCM and its limits on IVs and message lengths.
- David McGrew and John Viega, *The Galois/Counter Mode of Operation (GCM)* (2005). The original GCM specification; its test cases are used in [tests/test_modes.c](../tests/test_modes.c).
- [RFC 5652, section 6.3](https://www.rfc-editor.org/rfc/rfc5652#section-6.3): the PKCS#7 padding scheme. [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452): AES-GCM-SIV.

### Attacks mentioned in the course

- Serge Vaudenay, *Security Flaws Induced by CBC Padding: Applications to SSL, IPSEC, WTLS...* (Eurocrypt 2002). The padding oracle attack ([chapter 13](13-cbc-and-padding.md)).
- Antoine Joux, [Authentication Failures in NIST version of GCM](https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/800-38-series-drafts/gcm/joux_comments.pdf) (2006). Why a repeated GCM nonce reveals the hash key ([chapter 15](15-gcm.md)).
- Daniel J. Bernstein, [Cache-timing attacks on AES](https://cr.yp.to/antiforgery/cachetiming-20050414.pdf) (2005), and Dag Arne Osvik, Adi Shamir and Eran Tromer, [Cache Attacks and Countermeasures: the Case of AES](https://eprint.iacr.org/2005/271) (2006). Recovering AES keys from table lookups ([chapter 16](16-constant-time.md)).
- Emilia Käsper and Peter Schwabe, [Faster and Timing-Attack Resistant AES-GCM](https://eprint.iacr.org/2009/129) (2009). Bitsliced AES without tables.

### Learning more

- Jeff Moser, [A Stick Figure Guide to the Advanced Encryption Standard](http://www.moserware.com/2009/09/stick-figure-guide-to-advanced.html). A wonderful illustrated introduction.
- Joan Daemen and Vincent Rijmen, *The Design of Rijndael* (Springer, 2002; 2nd edition 2020). The designers explain every decision.
- Christof Paar and Jan Pelzl, *Understanding Cryptography* (Springer). Textbook with an excellent AES chapter; free video lectures are linked from the [book's website](https://www.crypto-textbook.com/).
- Wikipedia: [AES](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard), [Rijndael S-box](https://en.wikipedia.org/wiki/Rijndael_S-box), [Rijndael MixColumns](https://en.wikipedia.org/wiki/Rijndael_MixColumns), [AES key schedule](https://en.wikipedia.org/wiki/AES_key_schedule), [Finite field arithmetic](https://en.wikipedia.org/wiki/Finite_field_arithmetic).

### Credits

This course grew out of a tutorial previously published on progressive-coding.com ([archived copy](https://web.archive.org/web/20071225102048/http://www.progressive-coding.com/tutorial.php?id=0), [older version on cboard.cprogramming.com](https://cboard.cprogramming.com/c-programming/87805-%5Btutorial%5D-implementing-advanced-encryption-standard.html)). The explanation of GF(2⁸) multiplication follows the one by [Sam Trenholme](http://www.samiam.org/).

---

[⬅ Chapter 17: Using AES safely](17-using-aes-safely.md) | [Back to the course overview](README.md)
