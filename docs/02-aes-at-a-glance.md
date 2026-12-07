# Chapter 2: AES at a Glance

> **Goals:** know where AES comes from, its parameters (block size, key sizes, rounds), and the overall structure of the algorithm before we zoom into the details.

## A short history

In the 1970s the US standardised the **Data Encryption Standard (DES)**. Its 56-bit key was fine at the time, but by the late 1990s computers were fast enough to try every DES key in days. A replacement was needed.

In 1997 the US National Institute of Standards and Technology (NIST) started an **open, public competition**. Anyone in the world could submit an algorithm, and anyone could try to break the candidates:

- **1998:** 15 candidates accepted.
- **1999:** 5 finalists (MARS, RC6, Rijndael, Serpent, Twofish).
- **2000:** **Rijndael** selected, designed by the Belgian cryptographers [Joan Daemen](https://en.wikipedia.org/wiki/Joan_Daemen) and [Vincent Rijmen](https://en.wikipedia.org/wiki/Vincent_Rijmen).
- **2001:** published as **FIPS-197**, the Advanced Encryption Standard.

Today AES is everywhere: HTTPS, Wi-Fi (WPA2/WPA3), disk encryption, messaging apps, and most modern CPUs have dedicated AES instructions.

## The parameters

AES always works on **128-bit blocks** and supports three key sizes. The longer the key, the more rounds:

| Variant | Key size | Nk (key length in 32-bit words) | Nr (rounds) | Expanded key |
|---------|----------|------|------|------|
| AES-128 | 128 bits = 16 bytes | 4 | 10 | 176 bytes |
| AES-192 | 192 bits = 24 bytes | 6 | 12 | 208 bytes |
| AES-256 | 256 bits = 32 bytes | 8 | 14 | 240 bytes |

The block length in words, **Nb**, is always 4 (4 words × 4 bytes = 16 bytes).

> [!NOTE]
> **Rijndael vs. AES.** The original Rijndael allows block and key sizes of 128, 160, 192, 224 or 256 bits. AES is the subset with a fixed 128-bit block and three key sizes.

## A substitution-permutation network

DES is a [Feistel network](https://en.wikipedia.org/wiki/Feistel_network): each round only scrambles half of the block. AES is a [substitution-permutation network (SPN)](https://en.wikipedia.org/wiki/Substitution%E2%80%93permutation_network): every round transforms the *whole* block with

- **substitution** layers, which replace small pieces of data with other values (confusion), and
- **permutation / linear mixing** layers, which move and combine those pieces (diffusion),

alternated with mixing in a **round key** derived from the secret key.

## The 16-byte state

AES arranges the 16-byte block as a 4×4 grid of bytes called the **state**. All the steps of AES are operations on this grid: on single bytes, on rows, or on columns.

![The state and the key arranged as 4×4 grids](https://user-images.githubusercontent.com/1549028/234524844-c4aabe3b-eab8-4897-82f6-28abf2ec1b5d.png)

[Chapter 3](03-bytes-and-the-state.md) explains exactly how the bytes are placed in the grid.

## The four round steps

Each round applies four steps to the state:

| Step | What it does | Works on | Purpose |
|------|--------------|----------|---------|
| **SubBytes** | Replace every byte using a fixed table, the S-box | each byte | Confusion |
| **ShiftRows** | Rotate row *r* left by *r* positions | each row | Diffusion across columns |
| **MixColumns** | Multiply each column by a fixed matrix | each column | Diffusion within a column |
| **AddRoundKey** | XOR the state with this round's key | whole state | Brings in the secret key |

All four steps are **invertible**, which is what makes decryption possible.

> 💡 **Everyday picture: a 4×4 tile puzzle.** Imagine the state as 16 numbered tiles on a 4×4 board, and a round as four moves:
>
> | Step | Puzzle move |
> |------|-------------|
> | SubBytes | Relabel every tile using a fixed code book ("every 5 becomes a 9, every 9 becomes a 2, ...") |
> | ShiftRows | Slide the rows sideways like the rows of a sliding puzzle: row 0 stays, row 1 slides by one, ... |
> | MixColumns | Replace each column by a "blend" of its four tiles, so each new tile depends on all four old ones |
> | AddRoundKey | Lay a secret transparent stencil over the board and combine each tile with the stencil's number |
>
> The code book, the slides and the blend are public; only the stencils are secret. Each move alone is easy to undo, but after 10 rounds of all four the board is thoroughly scrambled, and you can't unscramble it without the stencils.

## The whole algorithm

```mermaid
flowchart TD
    K(["Cipher key<br/>16, 24 or 32 bytes"]) --> KE["KeyExpansion<br/>(ch. 9)"]
    KE --> RK(["Nr + 1 round keys<br/>16 bytes each"])

    P(["Plaintext: 16 bytes"]) --> ARK0["AddRoundKey<br/>(round key 0)"]
    ARK0 --> LOOP

    subgraph LOOP ["Rounds 1 to Nr - 1"]
        direction TB
        SB["SubBytes"] --> SR["ShiftRows"] --> MC["MixColumns"] --> ARK["AddRoundKey<br/>(round key i)"]
    end

    LOOP --> FINAL
    subgraph FINAL ["Final round Nr (no MixColumns)"]
        direction TB
        SB2["SubBytes"] --> SR2["ShiftRows"] --> ARK2["AddRoundKey<br/>(round key Nr)"]
    end

    FINAL --> C(["Ciphertext: 16 bytes"])
    RK -.-> ARK0
    RK -.-> ARK
    RK -.-> ARK2
```

Or as pseudo-code:

```text
Cipher(plaintext, key):
    roundKeys = KeyExpansion(key)            // Nr + 1 round keys
    state     = plaintext                    // as a 4x4 grid

    AddRoundKey(state, roundKeys[0])
    for round = 1 to Nr - 1:
        SubBytes(state)
        ShiftRows(state)
        MixColumns(state)
        AddRoundKey(state, roundKeys[round])

    SubBytes(state)                          // final round: no MixColumns
    ShiftRows(state)
    AddRoundKey(state, roundKeys[Nr])
    return state
```

![Overview of the AES encryption process](https://user-images.githubusercontent.com/1549028/234524395-752bb3be-813c-40ff-8dd0-f0a02029d229.png)

Things to notice:

- There is one more round key than there are rounds, because a key is added **before** the first round.
- The last round skips MixColumns. [Chapter 10](10-encryption.md) explains why this costs no security.
- The round keys are always **derived from the cipher key** by the key expansion; they are never chosen directly.

## Why so many rounds?

> 💡 **Everyday picture: shuffling cards.** One riffle shuffle of a new deck leaves long runs of cards in their original order; a careful observer could still guess a lot. Mathematicians showed that about **7 riffle shuffles** are needed before a 52-card deck is really mixed. A cipher round is like one shuffle: one round is weak, but each round builds on the previous one.

You can watch this happen. Here is the 16-byte block after each round when encrypting the text `Two One Nine Two` with the key `Thats my Kung Fu`:

```
plaintext         54776f204f6e65204e696e652054776f   "Two One Nine Two"
after round 0     001f0e543c4e08596e221b0b4774311a   (initial AddRoundKey)
after round 1     5847088b15b61cba59d4e2e8cd39dfce
after round 2     43c6a9620e57c0c80908ebfe3df87f37
after round 3     7876305470767d23993c375b4b3934f1
...
after round 9     09668b78a2d19a65f0fce6c47b3b3089
ciphertext        29c3505f571420f6402299b31a02d73a   (after round 10)
```

Notice that after round 0 each byte still depends on just *one* plaintext byte and *one* key byte: the very first byte is `00` because the `T` of "Two" (`54`) was XORed with the `T` of "Thats" (`54`). After round 1, each byte depends on 4 plaintext bytes; after round 2, on all 16, and the block looks like random noise. AES uses 10 rounds (or 12 or 14) to stay far beyond the point where any known analysis can still find patterns.

## The road ahead

The rest of the course builds this diagram from the bottom up:

```mermaid
flowchart LR
    A["Ch. 3<br/>State"] --> B["Ch. 4<br/>GF(2⁸) math"]
    B --> C["Ch. 5-8<br/>The four steps"]
    C --> D["Ch. 9<br/>Key expansion"]
    D --> E["Ch. 10-11<br/>Encrypt & decrypt"]
    E --> F["Ch. 12<br/>Real-world use"]
```

## Key takeaways

- AES = Rijndael with a 128-bit block and 128/192/256-bit keys, using 10/12/14 rounds.
- The data is a 4×4 grid of bytes, the **state**.
- Each round is SubBytes → ShiftRows → MixColumns → AddRoundKey; the last round has no MixColumns, and there is an extra AddRoundKey at the start.

---

[⬅ Chapter 1: Cryptography basics](01-cryptography-basics.md) | Next: [Chapter 3: Bytes, words and the state ➡](03-bytes-and-the-state.md)
