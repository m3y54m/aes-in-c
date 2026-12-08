# Chapter 3: Bytes, Words and the State

> **Goals:** read hexadecimal fluently, understand XOR, and know exactly how AES places 16 input bytes into its 4×4 **state**. Getting this mapping wrong is the most common bug in home-made AES implementations.

## Bits, bytes and hexadecimal

A **byte** is 8 bits, so it holds a value from 0 to 255. Writing bytes in binary is long (`01010111`), so we use **hexadecimal**: each group of 4 bits becomes one hex digit (`0`-`9`, `a`-`f`):

```
binary   0101 0111
hex         5    7     ->  0x57  (written {57} in the AES standard)
decimal  87
```

Each hex digit stands for exactly 4 bits, so converting is just a table lookup, one digit at a time:

| Hex | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | a | b | c | d | e | f |
|-----|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Binary | 0000 | 0001 | 0010 | 0011 | 0100 | 0101 | 0110 | 0111 | 1000 | 1001 | 1010 | 1011 | 1100 | 1101 | 1110 | 1111 |

AES data is always shown in hex. A 16-byte block like `3243f6a8885a308d313198a2e0370734` is just 16 bytes written one after another: `32 43 f6 a8 88 5a ...`.

### Example: text is just bytes

AES doesn't know about letters; it only sees bytes. Text is turned into bytes by a character encoding such as ASCII:

```
T  w  o     O  n  e     N  i  n  e     T  w  o
54 77 6f 20 4f 6e 65 20 4e 69 6e 65 20 54 77 6f
```

So the 16-character message `Two One Nine Two` is exactly one 16-byte AES block. On Linux or macOS you can see the bytes of any text with `printf 'Two One Nine Two' | xxd -p`.

> [!NOTE]
> **Why `uint8_t` and not `char` or `int`?** In C, plain `char` may be signed or unsigned depending on the compiler, and `int` can be 16, 32 or 64 bits. `uint8_t` from `<stdint.h>` is *exactly* 8 bits and unsigned on every platform, which is exactly what a byte in AES is. The code uses it everywhere.

## XOR: the most important operation

**XOR** (exclusive or, `^` in C, written `⊕`) compares two bits: the result is 1 if they are *different*:

| a | b | a ⊕ b |
|---|---|-------|
| 0 | 0 | 0 |
| 0 | 1 | 1 |
| 1 | 0 | 1 |
| 1 | 1 | 0 |

On bytes, XOR works on all 8 bit positions independently:

```
  0x57 = 0101 0111
⊕ 0x83 = 1000 0011
  ----   ---------
  0xd4 = 1101 0100
```

> 💡 **Everyday picture: a row of light switches.** Think of the 8 bits of a byte as 8 light switches. XOR with a "key" byte means: *wherever the key has a 1, flip that switch; wherever it has a 0, leave it alone.* Flipping a switch twice puts it back where it was.

A fun example: in ASCII, upper- and lower-case letters differ only in bit 5 (`0x20`). XOR with `0x20` flips that one switch:

```
'A' = 0x41 = 0100 0001
    ⊕ 0x20 = 0010 0000
'a' = 0x61 = 0110 0001     and   'a' ⊕ 0x20 = 'A' again
```

Three properties make XOR the workhorse of cryptography:

- `x ⊕ 0 = x` (XOR with zero changes nothing)
- `x ⊕ x = 0` (anything XORed with itself vanishes)
- therefore `(x ⊕ k) ⊕ k = x`: **XORing the same key twice undoes it**. This is why AddRoundKey ([chapter 8](08-addroundkey.md)) is its own inverse.

## Words

AES often groups 4 bytes into a **word** (32 bits). The key expansion ([chapter 9](09-key-expansion.md)) works entirely on words, and one word is exactly one **column** of the state.

```
word = [a0, a1, a2, a3]  e.g.  2b 7e 15 16  ->  written 2b7e1516
```

## The state: 16 bytes as a 4×4 grid

AES arranges the 16 bytes of a block in a 4×4 grid called the **state**. The rule is:

> Bytes fill the state **column by column**: the first four bytes are column 0, the next four are column 1, and so on.

If the input bytes are `in[0] in[1] ... in[15]`, the state is:

```
            column 0   column 1   column 2   column 3
row 0   |   in[0]      in[4]      in[8]      in[12]  |
row 1   |   in[1]      in[5]      in[9]      in[13]  |
row 2   |   in[2]      in[6]      in[10]     in[14]  |
row 3   |   in[3]      in[7]      in[11]     in[15]  |
```

or, as a formula: **`s[r][c] = in[r + 4c]`**.

![The 16 bytes of "Two One Nine Two" filling the 4x4 state column by column](images/state-mapping.svg)

The animated example shows each group of four bytes moving into one column:

![Animation: the bytes of Two One Nine Two fill the state one column at a time](images/animated-state-mapping.gif)

### Worked example

The plaintext from FIPS-197 Appendix B is `32 43 f6 a8 | 88 5a 30 8d | 31 31 98 a2 | e0 37 07 34`. Each group of four becomes one column:

```
32 88 31 e0
43 5a 31 37
f6 30 98 07
a8 8d a2 34
```

The output is read back in the same column-by-column order.

### Example: the state of a text message

Here is `Two One Nine Two` loaded into the state. Read the left grid **top to bottom, then left to right**, like the columns of a newspaper, and the message appears (`␣` is a space):

```
 T  O  N  ␣          54 4f 4e 20
 w  n  i  T          77 6e 69 54
 o  e  n  w          6f 65 6e 77
 ␣  ␣  e  o          20 20 65 6f
```

Reading the rows instead gives gibberish (`TON␣`, `wniT`, ...). An implementation that fills the grid row by row would put `Two␣` in the first *row*: the mirror image (transpose) of the correct state. Every later step would then operate on the wrong neighbours.

> [!WARNING]
> Filling the grid **row by row** instead is a very common mistake. Everything still "works" (encryption and decryption still undo each other), but your results will not match the standard or any other AES implementation. Always test against known values!

## In the code

The state type is defined in [include/aes.h](../include/aes.h):

```c
/** @brief A type definition for the 4x4 byte AES state matrix. */
typedef uint8_t aes_state_t[AES_STATE_DIM][AES_STATE_DIM];   // AES_STATE_DIM = 4, indexed [row][column]
```

Loading and storing are in [src/aes.c](../src/aes.c):

```c
void state_from_bytes(aes_state_t* state, const uint8_t bytes[AES_BLOCK_SIZE])
{
    // Bytes fill the state column by column: in[0..3] is column 0, in[4..7] is column 1, ...
    for (int r = 0; r < AES_STATE_DIM; r++)
        for (int c = 0; c < AES_STATE_DIM; c++)
            (*state)[r][c] = bytes[r + (AES_STATE_DIM * c)];
}
```

`state_to_bytes()` is the same loop with the assignment reversed.

## Try it yourself

1. Run `./build/aes_trace` and look at the `Input` box of round 0. Check that it matches the worked example above.
2. Run `./build/aes_trace 2b7e151628aed2a6abf7158809cf4f3c 000102030405060708090a0b0c0d0e0f`. Predict the `Input` box before you look.
3. Compute `0x3c ⊕ 0xa5` by hand, then check it with a calculator in "programmer" mode.

## Key takeaways

- Bytes are written in hex; `uint8_t` is the right C type for them.
- XOR is addition without carries, and XORing the same value twice cancels out.
- A word is 4 bytes = one column of the state.
- The state is filled **column by column**: `s[r][c] = in[r + 4c]`.

---

[⬅ Chapter 2: AES at a glance](02-aes-at-a-glance.md) | Next: [Chapter 4: Finite field math ➡](04-finite-field-math.md)
