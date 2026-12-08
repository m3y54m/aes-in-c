# Chapter 10: Encryption, Putting It All Together

> **Goals:** assemble the four steps and the key expansion into the complete AES cipher, follow one block through all 10 rounds with the trace program, and understand why the last round is different.

## The complete cipher

You now know every piece. Here is the cipher from FIPS-197 section 5.1 again ([chapter 2](02-aes-at-a-glance.md)):

```text
Cipher(in, key):
    w     = KeyExpansion(key)                    // chapter 9
    state = in                                   // chapter 3: column by column

    AddRoundKey(state, w[0..3])                  // chapter 8: key whitening
    for round = 1 to Nr - 1:
        SubBytes(state)                          // chapter 5: confusion
        ShiftRows(state)                         // chapter 6: spread across columns
        MixColumns(state)                        // chapter 7: mix within columns
        AddRoundKey(state, w[4*round .. 4*round+3])

    SubBytes(state)                              // final round
    ShiftRows(state)
    AddRoundKey(state, w[4*Nr .. 4*Nr+3])
    return state
```

## In the code

[src/aes.c](../src/aes.c) mirrors the pseudo-code exactly:

```c
static void cipher(aes_state_t* state, const uint8_t* expanded_key, size_t num_rounds)
{
    add_round_key(state, expanded_key);

    for (size_t round = 1; round < num_rounds; round++)
    {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, expanded_key + (AES_BLOCK_SIZE * round));
    }

    // The final round has no MixColumns.
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, expanded_key + (AES_BLOCK_SIZE * num_rounds));
}
```

The public function `aes_encrypt()` ([include/aes.h](../include/aes.h)) wraps it. It:

1. checks the arguments and looks up Nr for the key size (`aes_num_rounds()`),
2. expands the key into a 240-byte buffer on the stack, big enough for AES-256 (`aes_init()`),
3. loads the 16 input bytes into the state, column by column,
4. runs `cipher()`,
5. stores the state into the 16 output bytes,
6. overwrites the expanded key and state with zeros so no key material stays in memory (`aes_clear()`).

Steps 3 to 5 are `aes_encrypt_block()`. [Chapter 12](12-modes-and-ecb.md) splits the work this way so the key can be expanded once and reused for many blocks.

```c
uint8_t key[16]       = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                         0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
uint8_t plaintext[16] = {0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
                         0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34};
uint8_t ciphertext[16];

aes_error_t err = aes_encrypt(plaintext, ciphertext, key, AES_KEY_SIZE_128);
if (err != AES_SUCCESS)
    fprintf(stderr, "Encryption failed: %s\n", aes_error_to_string(err));
// ciphertext is now 39 25 84 1d 02 dc 09 fb dc 11 85 97 19 6a 0b 32
```

## Following one block through AES

The [animated illustrations](../animations/README.md) show the individual
steps using the `Two One Nine Two` example. The FIPS-197 trace below follows
the same steps with a different plaintext and key.

Run the trace program with no arguments. It encrypts the example from FIPS-197 Appendix B and prints every intermediate state, so you can compare it line by line with the standard:

```sh
./build/aes_trace
```

It first prints the key schedule ([chapter 9](09-key-expansion.md)), then the rounds. Round 0 is the initial AddRoundKey:

```
Round 0 (initial AddRoundKey)
  Input            Round key 0      After AddRoundKey
  32 88 31 e0      2b 28 ab 09      19 a0 9a e9
  43 5a 31 37      7e ae f7 cf      3d f4 c6 f8
  f6 30 98 07      15 d2 15 4f      e3 e2 8d 48
  a8 8d a2 34      16 a6 88 3c      be 2b 2a 08
```

Then every full round shows the four steps. You have already seen each column of round 1 in chapters 5 to 8:

```
Round 1
  Start of round   After SubBytes   After ShiftRows  After MixColumns Round key
  19 a0 9a e9      d4 e0 b8 1e      d4 e0 b8 1e      04 e0 48 28      a0 88 23 2a
  3d f4 c6 f8      27 bf b4 41      bf b4 41 27      66 cb f8 06      fa 54 a3 6c
  e3 e2 8d 48      11 98 5d 52      5d 52 11 98      81 19 d3 26      fe 2c 39 76
  be 2b 2a 08      ae f1 e5 30      30 ae f1 e5      e5 9a 7a 4c      17 b1 39 05
```

...and so on until the final round, which has no MixColumns:

```
Round 10 (final round: no MixColumns)
  Start of round   After SubBytes   After ShiftRows  Round key
  eb 59 8b 1b      e9 cb 3d af      e9 cb 3d af      d0 c9 e1 b6
  40 2e a1 c3      09 31 32 2e      31 32 2e 09      14 ee 3f 63
  f2 38 13 42      89 07 7d 2c      7d 2c 89 07      f9 25 0c 0c
  1e 84 e7 d2      72 5f 94 b5      b5 72 5f 94      a8 89 c8 a6

  Output
  39 02 dc 19
  25 dc 11 6a
  84 09 85 0b
  1d fb 97 32

Ciphertext: 3925841d02dc09fbdc118597196a0b32
```

Reading the output box column by column gives the ciphertext `39 25 84 1d | 02 dc 09 fb | dc 11 85 97 | 19 6a 0b 32`, exactly the value in FIPS-197.

Here is round 1 again as a picture, with colours showing which column each byte came from:

![Round 1 of the FIPS-197 example: SubBytes, ShiftRows, MixColumns and AddRoundKey](images/round-example.svg)

The trace program re-implements the round loop with `printf`s in between, using the same step functions as the library, and at the end checks its result against `aes_encrypt()`. Read [examples/aes_trace.c](../examples/aes_trace.c) to see how.

## Watching diffusion happen

Encrypt two messages that differ in a single bit, `Two One Nine Two` and `Two One Nine Twn` (`o` = `0x6f`, `n` = `0x6e`), with the key `Thats my Kung Fu`, and compare the two states after every round:

| After... | Bytes that differ (of 16) | Bits that differ (of 128) |
|----------|--------------------------:|--------------------------:|
| initial AddRoundKey | 1 | 1 |
| round 1 | 4 | 13 |
| round 2 | 16 | 74 |
| round 3 | 16 | 61 |
| round 4 | 16 | 63 |
| round 5 | 16 | 57 |
| ... | 16 | about 64 |
| round 10 (ciphertext) | 16 | 64 |

![Heat map of the differing bytes after each round: 1 byte, then 4, then all 16](images/diffusion.svg)

Read the table as a story:

1. **Initial AddRoundKey:** XOR touches each byte on its own, so the difference is still exactly one bit.
2. **Round 1:** SubBytes turns the one-bit difference into a multi-bit difference in that byte; MixColumns spreads it to the 4 bytes of its column.
3. **Round 2:** ShiftRows moves those 4 bytes into 4 different columns, and MixColumns spreads each of them through its column: all 16 bytes now differ.
4. **Rounds 3 to 10:** the difference keeps being stirred. About half of the 128 bits differ, which is exactly what two *unrelated* random blocks would look like.

> 💡 This is the kneading dough from [chapter 1](01-cryptography-basics.md#confusion-and-diffusion): after two folds the colour has reached every corner; the remaining rounds make sure no trace of the original pattern can be recovered.

To reproduce it, run both traces and compare the boxes round by round:

```sh
KEY=$(printf 'Thats my Kung Fu' | xxd -p)
./build/aes_trace $KEY $(printf 'Two One Nine Two' | xxd -p) > a.txt
./build/aes_trace $KEY $(printf 'Two One Nine Twn' | xxd -p) > b.txt
diff -y --width=200 a.txt b.txt | less
```

## Why does the last round skip MixColumns?

MixColumns is linear, so it can be "moved past" an XOR with a key: for any state `s` and key `k`,

```
MixColumns(s) ⊕ k  =  MixColumns(s ⊕ k')     where k' = InvMixColumns(k)
```

If the final round had MixColumns, an attacker could simply apply InvMixColumns to the ciphertext: they'd get the result of a cipher that ends with an AddRoundKey of a different (but equally unknown) key, followed by nothing. A final MixColumns therefore adds **no security**, only work. Leaving it out also makes the decryption algorithm structurally similar to encryption (see the "equivalent inverse cipher" in [chapter 11](11-decryption.md)).

## How many rounds are enough?

Thanks to ShiftRows + MixColumns, two rounds already give full diffusion ([chapter 6](06-shiftrows.md)). The designers proved that any 4-round differential or linear "trail" passes through at least 25 S-boxes, which makes these classic statistical attacks hopeless against more than a few rounds. The best known single-key attacks break only reduced versions (about 7 of the 10 rounds of AES-128), so 10 rounds leaves a safety margin, with 2 more rounds for every extra 64 bits of key. Against the full cipher, those attacks are only marginally faster than brute force and completely impractical. Related-key attacks on AES-192 and AES-256 are stronger, but they need encryptions under several keys related in a way the attacker chose. That is not normal use of one random key, and it is not a reason to prefer AES-128.

## Try it yourself

1. Run `./build/aes_trace` and compare the output with FIPS-197 Appendix B ([NIST link](https://csrc.nist.gov/pubs/fips/197/final)). Every box should match.
2. AES-256 known-answer test from FIPS-197 Appendix C.3:
   ```sh
   ./build/aes_trace 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 00112233445566778899aabbccddeeff
   ```
   The ciphertext must be `8ea2b7ca516745bfeafc49904b496089`. How many rounds were printed?
3. Watch the avalanche effect: run the trace twice with plaintexts that differ in one bit and compare the states round by round. After which round do all 16 bytes differ?
4. Write a tiny program that uses only the public API ([include/aes.h](../include/aes.h)) to encrypt a 16-character string, and print the ciphertext in hex.

## Key takeaways

- AES = KeyExpansion, then AddRoundKey, then Nr − 1 full rounds, then a final round without MixColumns.
- The trace program shows every intermediate state and reproduces FIPS-197 Appendix B exactly.
- The final MixColumns is omitted because it would add no security.

---

[⬅ Chapter 9: Key expansion](09-key-expansion.md) | Next: [Chapter 11: Decryption ➡](11-decryption.md)
