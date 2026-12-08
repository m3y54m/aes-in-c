# Chapter 7: MixColumns

> **Goals:** understand how MixColumns mixes the four bytes of every column with a matrix multiplication in GF(2⁸), compute one column by hand, and see why the matrix was chosen.

## How: a matrix times each column

MixColumns treats each column of the state as a vector of 4 bytes and multiplies it by a fixed 4×4 matrix:

```
 ┌ s'0 ┐   ┌ 02 03 01 01 ┐ ┌ s0 ┐
 │ s'1 │ = │ 01 02 03 01 │ │ s1 │
 │ s'2 │   │ 01 01 02 03 │ │ s2 │
 └ s'3 ┘   └ 03 01 01 02 ┘ └ s3 ┘
```

This is ordinary matrix multiplication, except that it uses the GF(2⁸) rules from [chapter 4](04-finite-field-math.md): **"+" is XOR** and **"×" is `gf_mul`** (written `•`). Written out:

```
s'0 = ({02}•s0) ⊕ ({03}•s1) ⊕       s2  ⊕       s3
s'1 =       s0  ⊕ ({02}•s1) ⊕ ({03}•s2) ⊕       s3
s'2 =       s0  ⊕       s1  ⊕ ({02}•s2) ⊕ ({03}•s3)
s'3 = ({03}•s0) ⊕       s1  ⊕       s2  ⊕ ({02}•s3)
```

The same operation is applied independently to each of the 4 columns.

> 💡 **Everyday picture: four smoothies from four fruits.** Put four fruits (the four bytes of a column) on the counter and make four smoothies, each with a different recipe: smoothie 0 is "2 parts fruit 0, 3 parts fruit 1, 1 part each of fruits 2 and 3", smoothie 1 shifts the recipe by one, and so on. **Every smoothie contains every fruit**, so changing any single fruit changes the taste of all four smoothies. The unusual part is only the arithmetic used for "2 parts" and "3 parts" (GF(2⁸) instead of normal multiplication), which guarantees you can always "un-blend" the smoothies again.

![MixColumns multiplies a column by a fixed matrix; every output byte depends on all four input bytes](images/mixcolumns.svg)

In the text example, the highlighted first column becomes `ba 75 f4 7a`;
the other columns are mixed independently:

![Animation: each state column is mixed into four new bytes](images/animated-mixcolumns.gif)

> [!NOTE]
> Each row of the matrix is the row above rotated one position to the right. That is because FIPS-197 actually defines MixColumns as multiplying the column, viewed as a polynomial, by the fixed polynomial `a(x) = {03}x³ + {01}x² + {01}x + {02}` modulo `x⁴ + 1`. The matrix is just a convenient way to write that.

## Worked example

Take the first column after ShiftRows in round 1 of the FIPS-197 example: `d4 bf 5d 30`. The expected result is `04 66 81 e5`.

First, the products we need (using xtime: shift left, XOR `0x1b` if the top bit was set; and `{03}•x = ({02}•x) ⊕ x`):

```
{02}•d4 :  d4 = 1101 0100, top bit set -> a8 ⊕ 1b = b3
{02}•bf :  bf = 1011 1111, top bit set -> 7e ⊕ 1b = 65
{03}•bf :  65 ⊕ bf                                 = da
{02}•5d :  5d = 0101 1101, top bit clear           = ba
{03}•5d :  ba ⊕ 5d                                 = e7
```

Now the first two rows:

```
s'0 = {02}•d4 ⊕ {03}•bf ⊕ 5d ⊕ 30 = b3 ⊕ da ⊕ 5d ⊕ 30 = 04   ✔
s'1 = d4 ⊕ {02}•bf ⊕ {03}•5d ⊕ 30 = d4 ⊕ 65 ⊕ e7 ⊕ 30 = 66   ✔
```

Rows 2 and 3 are an exercise below; the answers are `81` and `e5`.

## Why this matrix?

**Diffusion within a column.** The matrix is chosen so that if you change *any* 1 byte of the input column, *all 4* output bytes change. More precisely, the number of changed input bytes plus changed output bytes is always at least 5 (unless nothing changed). This is called a **branch number** of 5, the best possible for a 4×4 matrix, and such matrices are called **MDS** (maximum distance separable). Together with ShiftRows ([chapter 6](06-shiftrows.md)), this guarantees that changes spread quickly over the whole state.

### Example: one changed byte changes the whole column

Start with the simplest possible column, a single `01` and three zeros. Each output byte is "the first matrix coefficient of its row times `01`", so the result is just the first column of the matrix:

```
01 00 00 00   --MixColumns-->   02 01 01 03
```

One non-zero byte in, **four** non-zero bytes out. Now a real-looking column, and the same column with its last byte changed by one bit (`45` → `44`):

```
db 13 53 45   --MixColumns-->   8e 4d a1 bc
db 13 53 44   --MixColumns-->   8f 4c a2 be
                                ^^ ^^ ^^ ^^   all four bytes changed
```

(The differences `01 01 03 02` are exactly MixColumns applied to the difference `00 00 00 01`, because MixColumns is linear.)

A curiosity: a column with four *equal* bytes doesn't change at all, e.g. `01 01 01 01` → `01 01 01 01`, because each row adds up `{02} ⊕ {03} ⊕ {01} ⊕ {01} = {01}`. This doesn't hurt security: the state is mixed with secret round keys from the very first step, so an attacker who doesn't know the key can't steer it into such special columns.

**Speed.** The coefficients are only `{01}`, `{02}` and `{03}`:

- `{01}•x = x` (free),
- `{02}•x` = one xtime (a shift and a conditional XOR),
- `{03}•x = ({02}•x) ⊕ x`.

So encryption needs no general multiplications at all.

**Invertibility.** The matrix has an inverse in GF(2⁸), which decryption needs.

## Undoing it: InvMixColumns

InvMixColumns multiplies by the **inverse matrix**:

```
┌ 0e 0b 0d 09 ┐
│ 09 0e 0b 0d │
│ 0d 09 0e 0b │
└ 0b 0d 09 0e ┘
```

Its coefficients (`{09}`, `{0b}`, `{0d}`, `{0e}`, i.e. 9, 11, 13 and 14) are bigger, so InvMixColumns is noticeably slower than MixColumns in simple implementations. That is one reason AES decryption is often a little slower than encryption.

## In the code

[src/mix_columns.c](../src/mix_columns.c) stores both matrices and uses one helper that does the matrix-times-column product, written exactly as you would for ordinary numbers but with `gf_add` and `gf_mul`:

```c
static const uint8_t MIX_MATRIX[AES_STATE_DIM][AES_STATE_DIM] = {
    {0x02, 0x03, 0x01, 0x01},
    {0x01, 0x02, 0x03, 0x01},
    {0x01, 0x01, 0x02, 0x03},
    {0x03, 0x01, 0x01, 0x02},
};

static uint8_t field_mul(uint8_t a, uint8_t b)
{
#ifdef AES_CONSTANT_TIME
    return ct_mul(a, b);
#else
    return gf_mul(a, b);
#endif
}

static void multiply_each_column(aes_state_t* state, const uint8_t matrix[AES_STATE_DIM][AES_STATE_DIM])
{
    for (int c = 0; c < AES_STATE_DIM; c++)
    {
        uint8_t column[AES_STATE_DIM];
        for (int r = 0; r < AES_STATE_DIM; r++)
            column[r] = (*state)[r][c];

        for (int r = 0; r < AES_STATE_DIM; r++)
        {
            uint8_t sum = 0;
            for (int k = 0; k < AES_STATE_DIM; k++)
                sum = gf_add(sum, field_mul(matrix[r][k], column[k]));
            (*state)[r][c] = sum;
        }
    }
}

void mix_columns(aes_state_t* state)
{
    multiply_each_column(state, MIX_MATRIX);
}

void inv_mix_columns(aes_state_t* state)
{
    multiply_each_column(state, INV_MIX_MATRIX);
}
```

Note the copy into `column[]`: each output byte needs all four *original* input bytes, so we can't overwrite the state while we are still reading it. `field_mul()` is `gf_mul()` in a normal build; [chapter 16](16-constant-time.md) explains its constant-time twin `ct_mul()`.

> [!TIP]
> Real implementations usually hard-code the equations with `gf_xtime` instead of calling a general `gf_mul`, or merge SubBytes, ShiftRows and MixColumns into big precomputed "T-tables". This code favours readability.

### Example from the trace

```
  After ShiftRows  After MixColumns
  d4 e0 b8 1e      04 e0 48 28
  bf b4 41 27      66 cb f8 06
  5d 52 11 98      81 19 d3 26
  30 ae f1 e5      e5 9a 7a 4c
```

## Try it yourself

1. Finish the worked example: compute `s'2` and `s'3` of the first column. You need `{02}•5d = ba` and `{02}•30`, `{03}•30`.
2. Compute the second column (`e0 b4 52 ae` → `e0 cb 19 9a`). It is a good check that you've really understood xtime.
3. Run `./build/aes_trace` with plaintext `00000000000000000000000000000000` and then `01000000000000000000000000000000`. Look at how many bytes differ after MixColumns of round 1, and after MixColumns of round 2.
4. Multiply `MIX_MATRIX` by `INV_MIX_MATRIX` in GF(2⁸) (write a tiny test!). You should get the identity matrix.

## Key takeaways

- MixColumns multiplies every column by a fixed matrix, using XOR for "+" and GF(2⁸) multiplication for "×".
- It's designed so 1 changed input byte changes all 4 output bytes (branch number 5).
- Its coefficients 1, 2, 3 make it cheap; the inverse uses 9, 11, 13, 14.
- MixColumns is **not** applied in the final round ([chapter 10](10-encryption.md) explains why).

---

[⬅ Chapter 6: ShiftRows](06-shiftrows.md) | Next: [Chapter 8: AddRoundKey ➡](08-addroundkey.md)
