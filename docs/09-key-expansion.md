# Chapter 9: Key Expansion (the Key Schedule)

> **Goals:** understand how AES turns one short cipher key into a separate round key for every round, follow the computation of the first new words by hand, and see the extra step that AES-256 adds.

## Why: one key, many round keys

AddRoundKey ([chapter 8](08-addroundkey.md)) needs a fresh 16-byte round key **before the first round and after every round**: Nr + 1 round keys in total. Repeating the same key every time would make all rounds identical, which in some cipher designs can enable slide attacks. So AES stretches the cipher key into a longer **expanded key** (also called the **key schedule**):

| Variant | Cipher key | Nk | Nr | Round keys | Expanded key |
|---------|-----------|----|----|------------|--------------|
| AES-128 | 16 bytes | 4 words | 10 | 11 | 44 words = 176 bytes |
| AES-192 | 24 bytes | 6 words | 12 | 13 | 52 words = 208 bytes |
| AES-256 | 32 bytes | 8 words | 14 | 15 | 60 words = 240 bytes |

In general: **expanded key size = 16 × (Nr + 1) bytes = 4 × (Nr + 1) words**.

> 💡 **Everyday picture: one master key, a ring of room keys.** A hotel has one master key, but every room gets its own key cut from it. If one room key is copied, the other rooms are still different. The key expansion "cuts" one round key per round from your cipher key, in a fixed public way, so that every round is locked differently.

The expansion works on **words** (4 bytes, [chapter 3](03-bytes-and-the-state.md)). We call them `w[0], w[1], ...`. Round key `i` is simply the four words `w[4i], w[4i+1], w[4i+2], w[4i+3]`, one per column.

## The three building blocks

### RotWord

Rotate the 4 bytes of a word one position to the left:

```
RotWord( [a0, a1, a2, a3] ) = [a1, a2, a3, a0]        e.g.  09cf4f3c -> cf4f3c09
```

### SubWord

Apply the S-box ([chapter 5](05-subbytes.md)) to each of the four bytes:

```
SubWord( [a0, a1, a2, a3] ) = [S(a0), S(a1), S(a2), S(a3)]     e.g.  cf4f3c09 -> 8a84eb01
```

### Rcon: the round constants

`Rcon[j]` is the word `[rc_j, 00, 00, 00]`, where `rc_j` is `x^(j-1)` in GF(2⁸) ([chapter 4](04-finite-field-math.md)). In other words: start at `{01}` and keep multiplying by `{02}` with xtime:

| j | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 |
|---|---|---|---|---|---|---|---|---|---|----|
| rc_j | 01 | 02 | 04 | 08 | 10 | 20 | 40 | 80 | **1b** | **36** |

The jump from `80` to `1b` is xtime's reduction kicking in. AES-128 needs 10 constants, AES-192 needs 8 and AES-256 needs 7.

## The algorithm

This is the pseudo-code from FIPS-197 section 5.2:

```text
KeyExpansion(key):
    w[0 .. Nk-1] = the key, 4 bytes per word

    for i = Nk to 4*(Nr+1) - 1:
        temp = w[i-1]
        if i mod Nk == 0:
            temp = SubWord(RotWord(temp)) ⊕ Rcon[i / Nk]
        else if Nk > 6 and i mod Nk == 4:          // AES-256 only
            temp = SubWord(temp)
        w[i] = w[i-Nk] ⊕ temp
```

In words:

- The first Nk words are the cipher key itself.
- Every new word is **the word Nk positions earlier, XOR the previous word**.
- But at the start of every group of Nk words, the previous word is first scrambled with **RotWord, SubWord and Rcon**.
- AES-256 only: halfway through each group of 8 words, the previous word also goes through **SubWord**.

![AES-128 key expansion: every word is the word above XOR the word to its left; the first word of each round key uses g of the previous round key's last word](images/key-expansion.svg)

### Why these ingredients?

- **SubWord** makes the round keys a *non-linear* function of the cipher key, so knowing some round-key bits doesn't give simple equations for the others.
- **Rcon** makes every group different. Without it, a key like `00 00 ... 00` or one with lots of repetition would produce repeating round keys, and rounds that look alike are exactly what slide attacks exploit.
- **XOR with `w[i-Nk]`** spreads every key byte into all later words cheaply.

### Picture it as a grid (AES-128)

For AES-128 (Nk = 4) the rule becomes very visual if you write each round key as a row of 4 words. Call the RotWord → SubWord → Rcon scrambling `g`:

```
               word 0            word 1          word 2          word 3
round key 0    w0                w1              w2              w3          <- the cipher key
round key 1    w0 ⊕ g(w3)        w1 ⊕ w4         w2 ⊕ w5         w3 ⊕ w6
round key 2    w4 ⊕ g(w7)        w5 ⊕ w8         w6 ⊕ w9         w7 ⊕ w10
```

Read it as: **every word = the word directly above it ⊕ the word to its left**. Only the first word of each row has no left neighbour, so it uses the scrambled last word of the row above instead. It's like a knitting pattern where every stitch is tied to the stitch above and the stitch before it.

For the course's text key, this animation computes `g(w3)` step by step and
then builds each word of round key 1:

![Animation: g transforms the last word, which is XORed with the first word to begin round key one](images/animated-key-expansion.gif)

### Example: one key bit spreads through the round keys

Compare the all-zero key with a key whose very last bit is 1. Counting how many of the 16 bytes differ in each round key:

| Round key | 0 | 1 | 2 | 3 | 4 | 5 ... 10 |
|-----------|---|---|---|---|---|----------|
| Bytes that differ | 1 | 5 | 9 | 13 | 16 | 15 or 16 |

The single changed bit enters through `g` (the S-box makes it several bits), then the "above ⊕ left" rule drags it along each row. After four round keys, every byte is affected. You can reproduce this with `./build/aes_trace 00000000000000000000000000000000` and `./build/aes_trace 00000000000000000000000000000001`.

## Worked example: AES-128

The key from FIPS-197 Appendix A.1 is `2b7e1516 28aed2a6 abf71588 09cf4f3c`, so `w[0]..w[3]` are those four words, and Nk = 4.

**`w[4]`** (i = 4, and 4 mod 4 = 0, so the special treatment applies):

| Step | Value |
|------|-------|
| temp = w[3] | `09cf4f3c` |
| RotWord | `cf4f3c09` |
| SubWord | `8a84eb01` |
| ⊕ Rcon[1] = `01000000` | `8b84eb01` |
| ⊕ w[0] = `2b7e1516` | **`a0fafe17`** |

**`w[5]`** (i = 5, plain XOR): `w[1] ⊕ w[4]` = `28aed2a6 ⊕ a0fafe17` = **`88542cb1`**.

The whole computation of `w[4]`, byte by byte:

![Computing w4: RotWord, SubWord and Rcon turn w3 into g(w3), which is XORed with w0](images/key-g-function.svg)

Continuing gives `w[6] = 23a33939` and `w[7] = 2a6c7605`, so round key 1 is `a0fafe17 88542cb1 23a33939 2a6c7605`. Compare with the "Round key" box of round 1 in `./build/aes_trace`: its columns are exactly these four words.

## Worked example: the AES-256 extra step

Use the AES-256 key from FIPS-197 Appendix A.3 (Nk = 8). For `w[12]`, 12 mod 8 = 4, so the previous word goes through **SubWord only** (no RotWord, no Rcon):

| Step | Value |
|------|-------|
| temp = w[11] | `2067fcde` |
| SubWord | `b785b01d` |
| ⊕ w[4] = `1f352c07` | **`a8b09c1a`** |

Check it yourself with the trace program, which prints the whole key schedule first:

```sh
./build/aes_trace 603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4
```

The test `test_key_expansion()` checks this word against the standard too.

## In the code

[src/key_expansion.c](../src/key_expansion.c) follows the pseudo-code line by line. The expanded key is a flat byte array, and word `i` occupies bytes `4i .. 4i+3`. Instead of an Rcon table, the code computes the constants on the fly with `gf_xtime`, exactly as defined:

```c
void aes_expand_key(uint8_t* expanded_key, const uint8_t* key, aes_key_size_t key_size, size_t expanded_key_size)
{
    const size_t nk          = (size_t)key_size / AES_WORD_SIZE;
    const size_t total_words = expanded_key_size / AES_WORD_SIZE;
    uint8_t*     w           = expanded_key; // word i is w[4*i .. 4*i+3]

    // Rcon starts at {01} and is multiplied by x ({02}) in GF(2^8) every time
    // it is used: 01, 02, 04, 08, 10, 20, 40, 80, 1b, 36, ...
    uint8_t rcon = 0x01;

    // The first Nk words are the cipher key itself.
    memcpy(w, key, (size_t)key_size);

    for (size_t i = nk; i < total_words; i++)
    {
        uint8_t temp[AES_WORD_SIZE];
        memcpy(temp, &w[(i - 1) * AES_WORD_SIZE], AES_WORD_SIZE);

        if (i % nk == 0)
        {
            // First word of every Nk-word group: temp = SubWord(RotWord(temp)) ^ Rcon
            rot_word(temp);
            sub_word(temp);
            temp[0] ^= rcon;
            rcon = gf_xtime(rcon);
        }
        else if (nk > 6 && i % nk == 4)
        {
            // AES-256 only: an extra SubWord in the middle of each 8-word group.
            sub_word(temp);
        }

        // w[i] = w[i - Nk] ^ temp
        for (size_t b = 0; b < AES_WORD_SIZE; b++)
            w[(i * AES_WORD_SIZE) + b] = w[((i - nk) * AES_WORD_SIZE) + b] ^ temp[b];
    }
}
```

Only `temp[0]` gets Rcon, because the Rcon word is `[rc, 00, 00, 00]` and XOR with `00` changes nothing.

> [!NOTE]
> The key expansion only depends on the key, not on the data. Real implementations run it **once per key** and reuse the round keys for every block. The one-block functions `aes_encrypt()` and `aes_decrypt()` re-expand the key on every call to keep them simple; [chapter 12](12-modes-and-ecb.md#expanding-the-key-once-the-key-context) adds a key context that expands it once.

## A surprising property

Each step of the expansion can be run backwards: from **any** Nk consecutive words you can recompute all the others, including the cipher key. For AES-128 that means the *last* round key alone reveals the key. Side-channel attacks ([chapter 16](16-constant-time.md)) often target the last round for exactly this reason.

## Try it yourself

1. Compute `w[6]` and `w[7]` for the AES-128 example by hand (they are plain XORs) and check them with `./build/aes_trace`.
2. Expand the all-zero key: `./build/aes_trace 00000000000000000000000000000000`. Why is round key 1 `62636363 62636363 62636363 62636363`? (Hint: `S(00) = 63`, and Rcon[1] changes only the first byte.)
3. Why do `w[8]` and `w[10]` of the all-zero key come out equal? (Hint: write `w[10]` in terms of `w[8]`, `w[5]` and `w[6]`.) This kind of regularity is why weak, repetitive keys are a bad idea, and why Rcon is needed to keep later rounds from repeating.
4. Compute `w[4]` for AES-192 with the key from FIPS-197 A.2. Is RotWord/SubWord applied at `w[4]`? (Nk = 6.) The first one is at `w[6] = fe0c91f7`.

## Key takeaways

- The key expansion produces Nr + 1 round keys (44, 52 or 60 words).
- Each new word = word Nk back ⊕ previous word; the first word of every group is scrambled with **RotWord, SubWord and Rcon**.
- Rcon values are successive powers of `{02}` in GF(2⁸).
- AES-256 adds an extra SubWord in the middle of each 8-word group.

---

[⬅ Chapter 8: AddRoundKey](08-addroundkey.md) | Next: [Chapter 10: Encryption ➡](10-encryption.md)
