# Chapter 6: ShiftRows

> **Goals:** understand how ShiftRows moves bytes between columns, and why that simple move is essential for diffusion.

## How: rotate each row

ShiftRows rotates (cyclically shifts) each row of the state to the left. **Row `r` moves `r` positions**:

| Row | Shift left by |
|-----|---------------|
| 0 | 0 (unchanged) |
| 1 | 1 |
| 2 | 2 |
| 3 | 3 |

```
 s00 s01 s02 s03            s00 s01 s02 s03
 s10 s11 s12 s13    ---->   s11 s12 s13 s10
 s20 s21 s22 s23            s22 s23 s20 s21
 s30 s31 s32 s33            s33 s30 s31 s32
```

![ShiftRows rotates row r by r positions; colours show the original column of each byte](images/shiftrows.svg)

In this animated example, colors track the original columns as bytes wrap
around to the right:

![Animation: state rows rotate left by zero, one, two, and three positions](images/animated-shiftrows.gif)

As a formula: **`s'[r][c] = s[r][(c + r) mod 4]`**.

## Why: mixing *between* columns

The next step, MixColumns ([chapter 7](07-mixcolumns.md)), mixes the four bytes **inside** each column, but never touches two columns at once. Without ShiftRows, the state would stay in four separate 32-bit lanes. Each lane has only 2³² possible values, a codebook an attacker can tabulate, not a search over a 32-bit key. The key schedule would still mix the columns when it builds round keys, so the cipher would not literally split into four independent ciphers. ShiftRows is what mixes the state itself.

ShiftRows fixes that. Look at where the four bytes of the original column 0 (`s00 s10 s20 s30`) end up: `s00` stays in column 0, `s10` moves to column 3, `s20` to column 2, `s30` to column 1. **Each byte of a column goes to a different column.** After the following MixColumns, each new column depends on bytes from all four old columns.

### Example: label the bytes by their column

Write `A` on every byte that starts in column 0, `B` for column 1, and so on, then apply ShiftRows:

```
before            after ShiftRows
A  B  C  D        A  B  C  D
A  B  C  D   ->   B  C  D  A
A  B  C  D        C  D  A  B
A  B  C  D        D  A  B  C
```

Before, every column contained only one letter. Afterwards, **every column contains one of each letter**: `A B C D`, `B C D A`, ... When MixColumns then blends each column, it blends together material from all four original columns.

> 💡 **Everyday picture: four teams in an office.** Four teams (the columns) each hold a meeting where they share everything internally (MixColumns). If the teams never change, information never leaves a team. ShiftRows is a **staff rotation** before each meeting: one person from every team moves to a different team. After a single rotation plus a meeting, every team has heard news from all four teams.

Combined, ShiftRows and MixColumns achieve **full diffusion in two rounds**: after just two rounds, every output byte depends on every input byte.

```mermaid
flowchart LR
    A["1 changed byte"] -- "MixColumns<br/>round 1" --> B["1 changed column<br/>(4 bytes)"]
    B -- "ShiftRows<br/>round 2" --> C["4 bytes in 4<br/>different columns"]
    C -- "MixColumns<br/>round 2" --> D["all 16 bytes<br/>changed"]
```

This is exactly what happens in practice. Encrypting `Two One Nine Two` and `Two One Nine Twn` (one bit apart) with the same key, the two states differ in **1 byte** after the initial AddRoundKey, **4 bytes** after round 1 and **all 16 bytes** after round 2. [Chapter 10](10-encryption.md#watching-diffusion-happen) shows the full table.

## Undoing it: InvShiftRows

To undo it, rotate row `r` by `r` positions to the **right**: `s[r][(c + r) mod 4] = s'[r][c]`.

## In the code

[src/shift_rows.c](../src/shift_rows.c). Row 0 never moves, so the loop starts at row 1. A temporary copy of the row avoids overwriting bytes we still need:

```c
void shift_rows(aes_state_t* state)
{
    for (int r = 1; r < AES_STATE_DIM; r++)
    {
        uint8_t shifted[AES_STATE_DIM];
        for (int c = 0; c < AES_STATE_DIM; c++)
            shifted[c] = (*state)[r][(c + r) % AES_STATE_DIM];
        for (int c = 0; c < AES_STATE_DIM; c++)
            (*state)[r][c] = shifted[c];
    }
}

void inv_shift_rows(aes_state_t* state)
{
    // Undo the rotation: rotate row r by r positions to the RIGHT.
    for (int r = 1; r < AES_STATE_DIM; r++)
    {
        uint8_t shifted[AES_STATE_DIM];
        for (int c = 0; c < AES_STATE_DIM; c++)
            shifted[(c + r) % AES_STATE_DIM] = (*state)[r][c];
        for (int c = 0; c < AES_STATE_DIM; c++)
            (*state)[r][c] = shifted[c];
    }
}
```

### Example from the trace

Round 1 of `./build/aes_trace`. Check each row against the rule:

```
  After SubBytes   After ShiftRows
  d4 e0 b8 1e      d4 e0 b8 1e        row 0: not moved
  27 bf b4 41      bf b4 41 27        row 1: 1 to the left
  11 98 5d 52      5d 52 11 98        row 2: 2 to the left
  ae f1 e5 30      30 ae f1 e5        row 3: 3 to the left
```

## Try it yourself

1. Rotating row 2 left by 2 and rotating it right by 2 give the same result. Why? Is the same true for rows 1 and 3?
2. Comment out the `shift_rows(state)` call in `cipher()` in [src/aes.c](../src/aes.c), rebuild and run the tests. Then also comment out `inv_shift_rows(state)` in `inv_cipher()`. Encryption and decryption match again, yet the known-answer tests still fail. What does that tell you about testing crypto code only with "decrypt(encrypt(x)) == x"?
3. With ShiftRows removed, run `aes_trace` with two plaintexts that differ only in the first byte. Which ciphertext bytes change?

## Key takeaways

- ShiftRows rotates row `r` left by `r` positions; it only moves bytes.
- It spreads each column's bytes over all four columns, so the columns can't be attacked independently.
- Together with MixColumns it gives **full diffusion after two rounds**.

---

[⬅ Chapter 5: SubBytes](05-subbytes.md) | Next: [Chapter 7: MixColumns ➡](07-mixcolumns.md)
