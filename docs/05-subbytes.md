# Chapter 5: SubBytes and the S-box

> **Goals:** understand why AES needs a non-affine step, how the S-box table is built from GF(2⁸) math, and how SubBytes uses it.

## Why: the only non-affine step

Look at the other three steps:

- **ShiftRows** only moves bytes around. That move is linear: `ShiftRows(a ⊕ b) = ShiftRows(a) ⊕ ShiftRows(b)`.
- **MixColumns** is a matrix multiplication over GF(2⁸). That is linear over bits too, but it is multiplication and XOR, not "just XORs".
- **AddRoundKey** is an XOR with the round key. It is **affine**, not linear: `f(a ⊕ b) = f(a) ⊕ f(b)` fails unless that round key is zero.

ShiftRows and MixColumns are linear, and AddRoundKey only adds a constant. Together they are an affine system: for fixed round keys, if the round transformations were only these three, the whole block cipher would collapse into a set of linear equations that an attacker with a handful of plaintext/ciphertext pairs could solve with Gaussian elimination.

**Within the AES round function, SubBytes is the only step that is not affine.** It provides the *confusion* from [chapter 1](01-cryptography-basics.md), and without it the round function would lack the non-linearity AES needs. (The key expansion in [chapter 9](09-key-expansion.md) also uses the S-box through `SubWord`, adding non-linearity between the original key and the round keys.)

### Example: what "linear" means, and how to test it

For XOR-based ciphers, a function `f` is **linear** if `f(a ⊕ b) = f(a) ⊕ f(b)` for all inputs. In plain words: *if you know what `f` does to `a` and to `b`, you know for free what it does to `a ⊕ b`.* That's a gift to an attacker: a few known results can be combined to predict new ones without knowing the key.

Try it on xtime (multiply by `{02}`), which MixColumns uses:

```
xtime(01) = 02      xtime(02) = 04      xtime(01 ⊕ 02) = xtime(03) = 06
                                        xtime(01) ⊕ xtime(02) = 02 ⊕ 04 = 06    equal: linear
```

Now on the S-box:

```
S(01) = 7c          S(02) = 77          S(01 ⊕ 02) = S(03) = 7b
                                        S(01) ⊕ S(02) = 7c ⊕ 77 = 0b            not equal: non-linear
```

Knowing `S(01)` and `S(02)` does not let you derive `S(03)` using the linearity rule. That's the "no shortcuts" property the cipher needs.

> 💡 **Everyday picture: the newspaper cryptogram.** In a newspaper puzzle every letter is replaced by another letter (`A→Q`, `B→X`, ...). SubBytes is the same idea with an alphabet of 256 "letters" (all byte values). Two big differences: the AES substitution table is **public** (the secrecy comes from the round keys mixed in between), and it is carefully designed so that it has no patterns, unlike a random puzzle alphabet.

## How: replace every byte using a table

SubBytes replaces each of the 16 bytes of the state independently, using a fixed 256-entry lookup table called the **S-box** (substitution box):

```
s[r][c] = S-box[ s[r][c] ]
```

![SubBytes looks up every byte of the state in the S-box, e.g. S(19) = d4](images/subbytes.svg)

In the course's text example, the first round starts with `00`, so the S-box
replaces it with `63`; the other bytes are replaced in the same way:

![Animation: the state bytes are replaced in place by their S-box values](images/animated-subbytes.gif)

### Reading the S-box table

Split the input byte into two hex digits: the **first digit selects the row**, the **second digit selects the column**. For example `{53}` → row `5`, column `3` → **`{ed}`**.

![The AES S-box as a 16x16 table, with the lookup S(53) = ed highlighted](images/sbox-table.svg)

## How the S-box is built

The S-box is not a random table. Each entry is computed from the input byte `x` in two steps:

1. **Invert:** `b = x⁻¹` in GF(2⁸) ([chapter 4](04-finite-field-math.md)), with `{00}` mapping to `{00}`. This is strongly non-linear.
2. **Affine transform:** mix the bits of `b` and add a constant `{63}`:

   ```
   b'ᵢ = bᵢ ⊕ b₍ᵢ₊₄₎ ⊕ b₍ᵢ₊₅₎ ⊕ b₍ᵢ₊₆₎ ⊕ b₍ᵢ₊₇₎ ⊕ cᵢ      (indices mod 8, c = {63})
   ```

   A neat equivalent form: XOR `b` with four left-rotations of itself, then XOR `{63}`:

   ```
   S(x) = b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ {63}
   ```

Why the second step? Inversion alone has a very simple algebraic description (`x → x²⁵⁴`), and it maps `{00}→{00}` and `{01}→{01}`. The affine step hides the simple algebra and removes all fixed points: for the AES S-box, **S(x) ≠ x** and **S(x) ≠ x ⊕ {ff}** for every byte `x`.

### Worked example: S({53}) = {ed}

This example is from FIPS-197 section 5.1.1.

1. Inverse: `{53}⁻¹ = {ca}` (because `{53} • {ca} = {01}`).
2. Affine transform of `b = {ca}`:

   ```
   b            = ca  = 1100 1010
   rotl(b, 1)   = 95  = 1001 0101
   rotl(b, 2)   = 2b  = 0010 1011
   rotl(b, 3)   = 56  = 0101 0110
   rotl(b, 4)   = ac  = 1010 1100
   constant     = 63  = 0110 0011
   XOR of all   = ed  = 1110 1101
   ```

The table says `S-box[0x53] = 0xed`. ✔

Notice how small input changes cause big output changes: `00` and `01` differ in a single bit, but `S(00) = 63 = 0110 0011` and `S(01) = 7c = 0111 1100` differ in 5 of their 8 bits. The S-box is designed so that no simple relationship between input bits and output bits holds well.

Computing the inverse at runtime is slow, so table-based implementations **precompute all 256 entries** once and store them in a lookup table. (Constant-time software and hardware implementations can compute the S-box directly instead; [chapter 16](16-constant-time.md).)

## Undoing it: the inverse S-box

Since the S-box maps the 256 byte values to 256 *different* values (it is a **permutation**), it can be reversed with a second table, the **inverse S-box**: `InvS-box[S-box[x]] = x`. For example `InvS-box[0xed] = 0x53`. Decryption uses `InvSubBytes`, which is SubBytes with this inverse table.

## In the code

[src/sub_bytes.c](../src/sub_bytes.c) contains both tables (`aes_sbox`, `aes_inv_sbox`) and the two state operations:

```c
uint8_t sbox_value(uint8_t x)
{
#ifdef AES_CONSTANT_TIME
    return ct_sbox(x); // computed every time: no secret-dependent memory access (chapter 16)
#else
    return aes_sbox[x]; // a table lookup: fast and simple, but it can leak through the cache (chapter 16)
#endif
}

void sub_bytes(aes_state_t* state)
{
    for (int r = 0; r < AES_STATE_DIM; r++)
        for (int c = 0; c < AES_STATE_DIM; c++)
            (*state)[r][c] = sbox_value((*state)[r][c]);
}
```

In a normal build `sbox_value(x)` is just `aes_sbox[x]`. [Chapter 16](16-constant-time.md) explains the other branch, which computes the S-box instead of looking it up.

It also contains `compute_sbox_entry()`, which builds an entry from scratch using the two steps above:

```c
uint8_t compute_sbox_entry(uint8_t x)
{
    // Step 1: multiplicative inverse in GF(2^8) (non-linear).
    uint8_t b = gf_inv(x);

    // Step 2: affine transformation over GF(2).
    uint8_t result = b;
    for (int shift = 1; shift <= 4; shift++)
        result ^= (uint8_t)((b << shift) | (b >> (8 - shift)));

    return result ^ SBOX_AFFINE_CONSTANT;   // 0x63
}
```

The cipher itself never calls it; the test `test_sub_bytes()` in [tests/test_steps.c](../tests/test_steps.c) uses it to **prove the table is correct**: it rebuilds all 256 entries and compares them with `aes_sbox`.

### Example from the trace

`./build/aes_trace` shows round 1 of the FIPS-197 example. Every byte is replaced on its own, e.g. `{19}` → `{d4}` (row 1, column 9 of the table):

```
  Start of round   After SubBytes
  19 a0 9a e9      d4 e0 b8 1e
  3d f4 c6 f8      27 bf b4 41
  e3 e2 8d 48      11 98 5d 52
  be 2b 2a 08      ae f1 e5 30
```

> [!WARNING]
> **Side channels.** Looking up a secret byte in a table means the memory address depends on secret data. On real CPUs, cache timing can leak which table entries were used, and attacks based on this have recovered AES keys. Production code uses constant-time "bitsliced" implementations or hardware AES instructions instead. [Chapter 16](16-constant-time.md) shows the leak and computes the S-box without a table.

## Try it yourself

1. Use the S-box picture to look up S({00}), S({01}) and S({ff}).
2. Check the first column of the trace above with the table: `3d → 27`, `e3 → 11`, `be → ae`.
3. In the tests, print `compute_sbox_entry(x)` for `x = 0..15` and compare with the first row of the table.
4. Modify one value in `aes_sbox` and run the tests. Which tests fail, and why does `test_sub_bytes` catch it immediately?

## Key takeaways

- Within each round, SubBytes is the **only non-affine** step (ShiftRows and MixColumns are linear; AddRoundKey is affine); key expansion also uses the S-box via `SubWord`.
- Each S-box entry is **inverse in GF(2⁸)** followed by an **affine transform**; in practice it's a 256-byte lookup table.
- The inverse S-box undoes it for decryption.

---

[⬅ Chapter 4: Finite field math](04-finite-field-math.md) | Next: [Chapter 6: ShiftRows ➡](06-shiftrows.md)
