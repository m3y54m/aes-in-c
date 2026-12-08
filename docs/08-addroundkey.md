# Chapter 8: AddRoundKey

> **Goals:** understand the only step that uses the secret key, why it's a simple XOR, and why AES both starts and ends with it.

## How: XOR with the round key

Each round has its own 16-byte **round key**, produced by the key expansion ([chapter 9](09-key-expansion.md)). AddRoundKey XORs it into the state, byte by byte. The round key is laid out exactly like the state (column by column), so:

```
s'[r][c] = s[r][c] ⊕ k[r][c]
```

```
┌──────┬──────┬──────┬──────┐       ┌──────┬──────┬──────┬──────┐   ┌──────┬──────┬──────┬──────┐
│ s0,0 │ s0,1 │ s0,2 │ s0,3 │       │ k0,0 │ k0,1 │ k0,2 │ k0,3 │   │ s'0,0│ s'0,1│ s'0,2│ s'0,3│
│ s1,0 │ s1,1 │ s1,2 │ s1,3 │   ⊕   │ k1,0 │ k1,1 │ k1,2 │ k1,3 │ = │ s'1,0│ s'1,1│ s'1,2│ s'1,3│
│ s2,0 │ s2,1 │ s2,2 │ s2,3 │       │ k2,0 │ k2,1 │ k2,2 │ k2,3 │   │ s'2,0│ s'2,1│ s'2,2│ s'2,3│
│ s3,0 │ s3,1 │ s3,2 │ s3,3 │       │ k3,0 │ k3,1 │ k3,2 │ k3,3 │   │ s'3,0│ s'3,1│ s'3,2│ s'3,3│
└──────┴──────┴──────┴──────┘       └──────┴──────┴──────┴──────┘   └──────┴──────┴──────┴──────┘
```

![AddRoundKey XORs every byte of the state with the matching byte of the round key, e.g. 04 XOR a0 = a4](images/addroundkey.svg)

Here the text example's initial state is XORed with round key 0. For the
top-left bytes, `54 XOR 54 = 00`:

![Animation: the initial state is XORed with round key zero to form a new state](images/animated-addroundkey.gif)

Equivalently, column `c` of the state is XORed with **word** `w[4·round + c]` of the expanded key.

## Why XOR?

- **It's its own inverse.** `(s ⊕ k) ⊕ k = s` ([chapter 3](03-bytes-and-the-state.md)). Decryption uses the very same function with the same round key. No "InvAddRoundKey" is needed.
- **It's perfectly balanced.** If the key byte is unknown and random, the result is unknown and random, whatever the state byte was.
- **It's fast**: a single CPU instruction per byte (or per 16 bytes with vector instructions).

### Example: hiding and recovering a word

XOR the two letters `HI` with a 2-byte key, then XOR again with the same key:

```
text      'H' 'I'   =  48 49
key                 ⊕  3a 7f
hidden    'r' '6'   =  72 36      looks unrelated to "HI"
key                 ⊕  3a 7f
text      'H' 'I'   =  48 49      back again
```

Without the key, `72 36` could have come from *any* two letters: for each possible plaintext there is a key that produces it. That's why AddRoundKey is the step that actually locks the data: the other steps only scramble it in public, reversible ways.

You can even see it in the first round of the `Two One Nine Two` example with the key `Thats my Kung Fu`: the first plaintext byte `T` (`54`) meets the first key byte `T` (`54`), and `54 ⊕ 54 = 00`.
## Why start *and* end with AddRoundKey?

Every other step (SubBytes, ShiftRows, MixColumns) is public and uses no key. Anything they do *before* the first key is added, or *after* the last key is added, can be computed or undone by anyone, so it would add no security at all.

> 💡 **Everyday picture: a public maze with locked doors.** Think of SubBytes, ShiftRows and MixColumns as corridors of a maze whose map everybody has. The round keys are locked doors placed between the corridors. If the maze started with a corridor instead of a door, anyone could walk that first corridor without a key, so it would protect nothing. The same is true for a corridor after the last door.

That's why AES adds round key 0 **before** the first round and finishes the final round **with** AddRoundKey. The key "wraps" the whole computation. This idea is called **key whitening**.

## In the code

[src/add_round_key.c](../src/add_round_key.c). The round key is 16 consecutive bytes of the expanded key: four words, one per column.

```c
void add_round_key(aes_state_t* state, const uint8_t round_key[AES_BLOCK_SIZE])
{
    for (int c = 0; c < AES_STATE_DIM; c++)
        for (int r = 0; r < AES_STATE_DIM; r++)
            (*state)[r][c] ^= round_key[(c * AES_STATE_DIM) + r];
}
```

Round key `i` starts at `expanded_key + 16 * i`, which is how [src/aes.c](../src/aes.c) passes it in.

### Example from the trace

The end of round 1 in `./build/aes_trace`. The result is the "Start of round" state of round 2:

```
  After MixColumns   Round key 1       Start of round 2
  04 e0 48 28        a0 88 23 2a       a4 68 6b 02
  66 cb f8 06    ⊕   fa 54 a3 6c   =   9c 9f 5b 6a
  81 19 d3 26        fe 2c 39 76       7f 35 ea 50
  e5 9a 7a 4c        17 b1 39 05       f2 2b 43 49
```

For example `04 ⊕ a0 = a4`.

## Try it yourself

1. Check the other three bytes of the first column above: `66 ⊕ fa`, `81 ⊕ fe`, `e5 ⊕ 17`.
2. `test_add_round_key()` in [tests/test_steps.c](../tests/test_steps.c) applies the same round key twice. What does it expect, and why?
3. Thought experiment: suppose AES skipped the *initial* AddRoundKey. You know the plaintext. How much of round 1 could you compute without knowing the key?

## Key takeaways

- AddRoundKey XORs a 16-byte round key into the state; it's the **only step that uses the key**.
- XOR is its own inverse, so decryption uses the same function.
- AES begins and ends with AddRoundKey (key whitening) so no public step sits unprotected at the edges.

---

[⬅ Chapter 7: MixColumns](07-mixcolumns.md) | Next: [Chapter 9: Key expansion ➡](09-key-expansion.md)
