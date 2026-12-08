# Learn AES Step by Step

This folder is a small course on the **Advanced Encryption Standard (AES)**. It starts from "what is encryption?", builds a complete, working AES implementation in C that you can run, trace and test, and then turns it into something closer to what real systems use: modes of operation for whole messages, authenticated encryption and constant-time code.

> [!CAUTION]
> The code in this repository is for **learning only**. Do not use it to protect real data. [Chapter 17](17-using-aes-safely.md) explains why, and what to use instead.

## How the course works

Every chapter covers **one idea** and follows the same pattern:

1. **Why**: the problem this piece of AES solves.
2. **How**: the idea, with diagrams.
3. **Intuition**: boxes marked 💡 give an everyday picture (a combination lock, shuffling cards, kneading dough, ...), and small toy examples show the idea with numbers you can follow in your head.
4. **Worked example**: real numbers taken from the standards (FIPS-197 for AES itself, NIST SP 800-38A and the GCM specification for the modes), so you can check every byte by hand.
5. **In the code**: the matching C source file. Each AES building block lives in its own small file.
6. **Try it yourself**: short exercises using the trace program, the modes demo and the tests.

## Learning path

| # | Chapter | You will learn | Code |
|---|---------|----------------|------|
| **Part I: Foundations** | | | |
| 1 | [Cryptography basics](01-cryptography-basics.md) | Plaintext, ciphertext, keys, block ciphers, confusion and diffusion | |
| 2 | [AES at a glance](02-aes-at-a-glance.md) | Where AES comes from and how its rounds are put together | |
| 3 | [Bytes, words and the state](03-bytes-and-the-state.md) | Hex notation, XOR, and how 16 bytes become a 4×4 grid | [aes.c](../src/aes.c) |
| 4 | [Finite field math](04-finite-field-math.md) | The "byte arithmetic" AES uses: GF(2⁸) | [gf256.c](../src/gf256.c) |
| **Part II: The four round steps** | | | |
| 5 | [SubBytes](05-subbytes.md) | The S-box, the only non-linear step | [sub_bytes.c](../src/sub_bytes.c) |
| 6 | [ShiftRows](06-shiftrows.md) | Spreading bytes across columns | [shift_rows.c](../src/shift_rows.c) |
| 7 | [MixColumns](07-mixcolumns.md) | Mixing the bytes inside each column | [mix_columns.c](../src/mix_columns.c) |
| 8 | [AddRoundKey](08-addroundkey.md) | Bringing the secret key in | [add_round_key.c](../src/add_round_key.c) |
| **Part III: Putting it together** | | | |
| 9 | [Key expansion](09-key-expansion.md) | Turning one key into a round key for every round | [key_expansion.c](../src/key_expansion.c) |
| 10 | [Encryption](10-encryption.md) | The complete cipher, round by round | [aes.c](../src/aes.c) |
| 11 | [Decryption](11-decryption.md) | Running everything backwards | [aes.c](../src/aes.c) |
| **Part IV: Modes of operation** | | | |
| 12 | [The key context and ECB](12-modes-and-ecb.md) | Expanding the key once; encrypting every block on its own, and why that leaks | [aes.c](../src/aes.c), [mode_ecb.c](../src/mode_ecb.c) |
| 13 | [CBC and padding](13-cbc-and-padding.md) | Chaining blocks together, IVs, padding, and padding oracle attacks | [mode_cbc.c](../src/mode_cbc.c), [padding.c](../src/padding.c) |
| 14 | [CTR mode](14-ctr.md) | AES as a stream cipher; why a nonce must never repeat | [mode_ctr.c](../src/mode_ctr.c) |
| 15 | [GCM](15-gcm.md) | Authenticated encryption: a tag computed in GF(2¹²⁸) detects every change | [mode_gcm.c](../src/mode_gcm.c) |
| **Part V: The real world** | | | |
| 16 | [Constant-time AES](16-constant-time.md) | Side channels; computing the S-box without tables or secret branches | [constant_time.c](../src/constant_time.c) |
| 17 | [Using AES safely](17-using-aes-safely.md) | A checklist for real data, and what to use instead of this code | |
| | [Glossary and references](glossary.md) | All the terms in one place, plus further reading | |

> [!TIP]
> If you are in a hurry, read chapters 2, 3 and 10 first to see the big picture, then come back for the details. Chapter 4 is the most mathematical one: on a first read you can treat "multiplication in GF(2⁸)" as a black box function and return to it later. If you only want to know how to use AES correctly, chapters 12 to 15 and 17 stand on their own.

## What you need

- Basic C (arrays, loops, functions, pointers).
- Comfort with binary and hexadecimal numbers helps, but [chapter 3](03-bytes-and-the-state.md) gives a refresher.
- No prior cryptography or advanced math is needed.

## Learning tools

**Animated illustrations** appear alongside the relevant chapters' static
diagrams. The [animation source and rendering guide](../animations/README.md)
explain how to reproduce them.

**The trace program** prints the 4×4 state after every single step of every round:

```sh
./build/aes_trace                                  # the worked example from FIPS-197 Appendix B
./build/aes_trace 000102030405060708090a0b0c0d0e0f # your own key (32, 48 or 64 hex digits)
./build/aes_trace <key-hex> <plaintext-hex>        # your own key and 16-byte block
```

**The modes demo** shows what each mode of operation protects against, and what it doesn't: equal blocks under ECB, the `$100` to `$900` attack on CBC and CTR, a reused nonce, and GCM catching every change:

```sh
./build/aes_modes            # all demonstrations
./build/aes_modes cbc        # or one of: ecb, cbc, ctr, gcm
```

**The tests** check every building block against numbers printed in the standards: [tests/test_steps.c](../tests/test_steps.c) each step of AES, [tests/test_modes.c](../tests/test_modes.c) the modes of operation. When you change something to experiment, run them to see exactly what broke:

```sh
cmake --build --preset debug && ctest --preset debug    # or: mise run test
```

See the [main README](../README.md#quick-start) for how to build the project.

## About the diagrams

All diagrams in [images/](images/) are SVG files generated by [images/generate_diagrams.py](images/generate_diagrams.py). The script contains a tiny reference AES (checked against FIPS-197 when it runs), so every byte shown in a picture is computed, not typed by hand. After changing an example, regenerate them with:

```sh
python3 docs/images/generate_diagrams.py
```

The diagrams share the look of the animations: the same colours, rounded byte tiles, [Inter](https://rsms.me/inter/) for text and [JetBrains Mono](https://www.jetbrains.com/lp/mono/) for bytes. GitHub shows SVGs as images, which cannot load web fonts, so each SVG embeds small subsets of the two fonts from [images/fonts/](images/fonts/). The subsets only contain the characters in [charset.txt](images/fonts/charset.txt), and the generator stops with an error if a diagram uses any other character. To add one, put it in `charset.txt` and run `mise run docs:fonts` to rebuild the subsets.

## Notation used throughout

Many examples use a readable message, `Two One Nine Two`, encrypted with the key `Thats my Kung Fu`. Both are exactly 16 characters, i.e. one AES-128 block and one AES-128 key, so you can follow the text through the whole cipher with `aes_trace`.

| Notation | Meaning |
|----------|---------|
| `0x57`, `{57}` | A byte written in hexadecimal. FIPS-197 writes `{57}`; C writes `0x57`. |
| `⊕` | Bitwise XOR (`^` in C). In AES this is also "addition". |
| `•` | Multiplication in the finite field GF(2⁸) (`gf_mul()` in the code). |
| `s[r][c]` | The state byte in row `r`, column `c`. |
| `w[i]` | Word number `i` (4 bytes) of the expanded key. |
| Nk, Nr, Nb | Key length in words (4/6/8), number of rounds (10/12/14), block length in words (always 4). |

---

Next: [Chapter 1: Cryptography basics ➡](01-cryptography-basics.md)
