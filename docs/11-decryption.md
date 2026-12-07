# Chapter 11: Decryption

> **Goals:** understand how AES decryption undoes encryption by applying the inverse of each step in reverse order, and read the decryption code.

## The idea: undo everything, backwards

Encryption is a sequence of invertible steps. To decrypt, apply the **inverse** of each step in **reverse order**, using the round keys from **last to first**. The key expansion is exactly the same as for encryption.

> 💡 **Everyday picture: socks and shoes.** In the morning you put on your socks, then your shoes. In the evening you can't take your socks off first: you take off the shoes, *then* the socks. Undoing a sequence of steps always means undoing the **last** step **first**. AES decryption is the evening routine of AES encryption.

### Example: undoing a tiny two-step "cipher"

Take a toy cipher on a single byte: first XOR with a key `k = 0x0f`, then rotate the bits left by 1.

```
encrypt:  0x41 --XOR 0f--> 0x4e --rotate left--> 0x9c
decrypt:  0x9c --rotate right--> 0x4e --XOR 0f--> 0x41     (reverse order, inverse steps)
```

Doing the inverse steps in the *wrong* order fails: `0x9c ⊕ 0f = 0x93`, rotated right gives `0xc9`, not `0x41`. AES decryption is the same idea with four kinds of steps and 10 to 14 rounds.

| Encryption step | Inverse used for decryption | Covered in |
|-----------------|-----------------------------|------------|
| SubBytes | InvSubBytes (inverse S-box) | [Chapter 5](05-subbytes.md) |
| ShiftRows | InvShiftRows (rotate right) | [Chapter 6](06-shiftrows.md) |
| MixColumns | InvMixColumns (matrix with 0e 0b 0d 09) | [Chapter 7](07-mixcolumns.md) |
| AddRoundKey | AddRoundKey (XOR is its own inverse) | [Chapter 8](08-addroundkey.md) |

## The inverse cipher

Write encryption out and reverse it. The last thing encryption did was `AddRoundKey(Nr)`, so that's the first thing decryption undoes:

```text
InvCipher(in, key):
    w     = KeyExpansion(key)                    // the same round keys as encryption
    state = in

    AddRoundKey(state, round key Nr)             // undo the final AddRoundKey
    for round = Nr - 1 down to 1:
        InvShiftRows(state)
        InvSubBytes(state)
        AddRoundKey(state, round key `round`)
        InvMixColumns(state)

    InvShiftRows(state)                          // undo ShiftRows and SubBytes of round 1
    InvSubBytes(state)
    AddRoundKey(state, round key 0)              // undo the initial key whitening
    return state
```

> [!NOTE]
> **Why InvShiftRows before InvSubBytes?** Strictly reversing "SubBytes, ShiftRows" gives "InvShiftRows, InvSubBytes", which is what we do. But the order of these two doesn't actually matter: SubBytes changes each byte independently of its position, and ShiftRows moves bytes without changing them, so they **commute**. It's like putting on a hat and a pair of gloves: they don't interfere, so either order gives the same result. Socks and shoes, on the other hand, interfere, and so do AddRoundKey and InvMixColumns.

```mermaid
flowchart LR
    subgraph ENC ["Encryption round i"]
        direction LR
        A1["SubBytes"] --> A2["ShiftRows"] --> A3["MixColumns"] --> A4["AddRoundKey(i)"]
    end
    subgraph DEC ["Decryption undoes it right to left"]
        direction LR
        B1["AddRoundKey(i)"] --> B2["InvMixColumns"] --> B3["InvShiftRows"] --> B4["InvSubBytes"]
    end
    ENC -.-> DEC
```

The code groups the steps slightly differently (InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns per loop iteration), but it's the same sequence of operations, just cut into loop iterations at a different place.

## In the code

`inv_cipher()` in [src/aes.c](../src/aes.c):

```c
static void inv_cipher(aes_state_t* state, const uint8_t* expanded_key, size_t num_rounds)
{
    add_round_key(state, expanded_key + (AES_BLOCK_SIZE * num_rounds));

    for (size_t round = num_rounds - 1; round >= 1; round--)
    {
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, expanded_key + (AES_BLOCK_SIZE * round));
        inv_mix_columns(state);
    }

    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(state, expanded_key);
}
```

`aes_decrypt()` is the same wrapper as `aes_encrypt()` (both go through `process_block()`), just calling `inv_cipher()` instead of `cipher()`.

## The equivalent inverse cipher (optional)

Notice that the decryption loop has a different *shape* from encryption (AddRoundKey comes *before* InvMixColumns). FIPS-197 section 5.3.5 shows that by using the linearity of MixColumns you can rewrite decryption as

```text
InvSubBytes → InvShiftRows → InvMixColumns → AddRoundKey(modified key)
```

which has exactly the same structure as an encryption round. The "modified" round keys are just `InvMixColumns(round key)`, precomputed once. This lets hardware and optimised software reuse the same round structure (and table tricks) for both directions. This repository uses the straightforward version because it's easier to follow.

## Try it yourself

1. `run_fips_test_case()` in [tests/test_aes.c](../tests/test_aes.c) encrypts and then decrypts each FIPS-197 vector. Read it and run `ctest --test-dir build --output-on-failure`.
2. Swap `inv_shift_rows` and `inv_sub_bytes` everywhere in `inv_cipher()`. Do the tests still pass? Why? (See the note above.)
3. Swap `add_round_key` and `inv_mix_columns` inside the loop. Do the tests still pass? Why not?
4. Extend `aes_trace` so it also prints every step of the decryption, and check that the states appear in exactly the reverse order of the encryption trace.

## Key takeaways

- Decryption applies InvShiftRows, InvSubBytes, AddRoundKey and InvMixColumns, using the round keys in reverse order.
- The key expansion is identical for encryption and decryption.
- InvMixColumns uses larger coefficients, so decryption is a bit slower in simple implementations.

---

[⬅ Chapter 10: Encryption](10-encryption.md) | Next: [Chapter 12: Using AES safely ➡](12-using-aes-safely.md)
