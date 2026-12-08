# Chapter 16: Constant-Time AES: Avoiding Timing Leaks

> **Goals:** see how a perfectly correct AES implementation can leak its key through timing, learn the rules for writing constant-time code, and replace the S-box table and the branches in GF(2⁸) multiplication with code that does the same work whatever the secret is.

## Side channels: leaking through *how*, not *what*

Everything so far was about **what** AES computes, and all of it checks out: the tests match the standard byte for byte. But a program also has observable behaviour **while** it computes: how long it takes, which memory it touches, how much power it draws. If any of that depends on secret data, an attacker who can measure it learns something about the secret. That is a **side channel**.

> 💡 **Everyday picture: the safe-cracker.** In films, a safe-cracker presses an ear to the safe and listens to the clicks of the dial. The lock's design is perfectly fine; the *sound it makes while working* gives the combination away. Side-channel attacks listen to the "clicks" of a computer.

This is not a theoretical worry. Daniel Bernstein recovered an AES key from a server across a network in 2005, just by timing its responses, and Osvik, Shamir and Tromer showed in 2006 that a program sharing a CPU with an AES implementation can read its key from the cache within seconds. Similar attacks have since worked across processes, virtual machines and browser tabs.

## The two leaks in our code

### Leak 1: table lookups

SubBytes looks up `aes_sbox[x]` ([chapter 5](05-subbytes.md)). In the first round, `x = plaintext byte ⊕ key byte`, so **the memory address depends on the key**. The CPU doesn't fetch single bytes from memory, it fetches whole **cache lines** of 64 bytes and keeps them in a small, fast cache. The 256-byte S-box occupies 4 cache lines. Which ones are in the cache afterwards depends on which entries were used, and an attacker who shares the cache can measure that (by timing their own memory accesses):

![The S-box divided into four cache lines of 64 bytes. In this simplified picture, looking up S(53) loads line 1, which would reveal the top two bits of the index](images/cache-timing.svg)

In this simplified picture, one observed lookup reveals the top two bits of `plaintext ⊕ key`, and with a known plaintext, of the key byte. A real attack is less direct: the attacker usually cannot watch a single lookup, only which cache lines were touched across many of them, and the practical attacks have mostly targeted large T-tables rather than a 256-byte S-box. The idea is the same. The address depends on the key, and the cache remembers the address. Repeat with many plaintexts, use finer measurements and later rounds, and the whole key can fall out.

### Leak 2: branches on secret data

`gf_mul()` ([chapter 4](04-finite-field-math.md)) contains `if (b & 1) product ^= a;`, and `gf_xtime()` asks `(a & 0x80) ? ... : ...`. MixColumns calls them with state bytes, which are secret. A branch that is sometimes taken and sometimes not can take different amounts of time, and the CPU's branch predictor remembers recent outcomes, which other code can probe.

## The rules of constant-time code

"Constant time" doesn't mean every call takes exactly the same number of nanoseconds. It means **nothing an attacker can observe depends on a secret**. In practice, three rules:

1. **No branches on secrets**: no `if`, `?:`, `while` or `&&` whose outcome depends on secret data.
2. **No memory addresses from secrets**: no `table[secret]`.
3. **No variable-time instructions on secrets**, such as division on many CPUs.

Branches and addresses that only depend on **public** values (the round number, the message length, the exponent 254) are fine.

## Technique 1: masks instead of if

The trick is to turn a secret bit into a **mask** that is either all zeros or all ones, and use AND instead of `if`:

```c
uint8_t mask = (uint8_t)(0U - bit);   // bit = 0 -> 0x00,  bit = 1 -> 0xff
result ^= value & mask;               // same as: if (bit) result ^= value;
```

Both outcomes run exactly the same instructions; only the data differs.

### Example: xtime without a branch

`ct_xtime()` in [src/constant_time.c](../src/constant_time.c) turns the top bit of `a` into the mask:

```c
uint8_t ct_xtime(uint8_t a)
{
    return (uint8_t)((uint8_t)(a << 1) ^ (GF_REDUCTION & mask_from_bit((uint8_t)(a >> 7))));
}
```

Check it with the values from [chapter 4](04-finite-field-math.md):

```
ct_xtime(57): 57 << 1 = ae, top bit 0 -> mask 00, 1b & 00 = 00, result ae
ct_xtime(ae): ae << 1 = 5c, top bit 1 -> mask ff, 1b & ff = 1b, result 5c ⊕ 1b = 47
```

`ct_mul()` is `gf_mul()`'s loop with `if (b & 1) product ^= a` replaced by `product ^= a & mask_from_bit(b)`, and `ct_xtime()` inside. GHASH in [chapter 15](15-gcm.md) already used the same trick on 128-bit values.

## Technique 2: compute the S-box instead of looking it up

There is no mask trick for `aes_sbox[x]`: reading one entry of a table always touches the address of that entry. (Reading **all** 256 entries every time and keeping the right one with a mask works, but it's slow.) Here we go back to how the S-box is defined in [chapter 5](05-subbytes.md): the inverse in GF(2⁸), then an affine transform. Both can be computed with constant-time arithmetic:

```c
uint8_t ct_sbox(uint8_t x)
{
    const uint8_t b = ct_inv(x);
    return b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63;
}
```

- `ct_inv(x)` computes x²⁵⁴ by square-and-multiply, exactly like `gf_inv()`. Its loop branches on the bits of the exponent 254, but that's a public constant: every call performs the same 7 multiplications and 8 squarings, each with `ct_mul()`.
- The affine transform uses only shifts and XORs, which never depended on the data.

The inverse S-box undoes the two steps in the opposite order. The inverse of the affine transform is another affine transform:

```c
uint8_t ct_inv_sbox(uint8_t y)
{
    const uint8_t b = rotl8(y, 1) ^ rotl8(y, 3) ^ rotl8(y, 6) ^ 0x05;
    return ct_inv(b);
}
```

The test [tests/test_constant_time.c](../tests/test_constant_time.c) checks every input: all 256 S-box and inverse S-box entries, and all 65 536 products `ct_mul(a, b)` against `gf_mul(a, b)`.

### Example: S(53) the slow way

`ct_sbox(53)` doesn't look anything up. It computes `ct_inv(53) = ca` with 15 multiplications, then applies the affine transform to `ca`, exactly the worked example of [chapter 5](05-subbytes.md#worked-example-s53--ed): the result is `ed`, the same value the table holds.

## Switching it on

The readable table-based code stays the default, because it's what chapters 4 to 7 explain. Building with the CMake option `AES_CONSTANT_TIME=ON` switches three places to the constant-time functions:

| Function | Normal build | `AES_CONSTANT_TIME` build |
|----------|--------------|---------------------------|
| `sbox_value()` (SubBytes, SubWord in the key expansion) | `aes_sbox[x]` | `ct_sbox(x)` |
| `inv_sbox_value()` (InvSubBytes) | `aes_inv_sbox[x]` | `ct_inv_sbox(x)` |
| `field_mul()` (MixColumns, InvMixColumns) | `gf_mul(a, b)` | `ct_mul(a, b)` |

```sh
cmake --preset constant-time && cmake --build --preset constant-time && ctest --preset constant-time
# or: mise run constant-time
```

Every test, including the FIPS-197 and NIST mode tests, then runs through the constant-time code. CI does the same on every push.

### What it costs

Computing an inverse with 15 multiplications of 8 steps each is a lot more work than one table lookup. Encrypting 1 MiB in CTR mode with Release builds on one machine:

| Build | Speed |
|-------|-------|
| Table S-box (default) | about 4.4 MB/s |
| `AES_CONSTANT_TIME` | about 1.0 MB/s, roughly 4.5 times slower |

Both are slow next to real libraries (which reach gigabytes per second); this code is written to be read.

## Can you trust the compiler?

C makes **no promise** about timing. The compiler is free to turn masks into branches, or branches into masks, whenever it thinks that's faster. Compiling the two multiplications on x86 shows how much this varies:

| | `gf_mul()` (with `if`) | `ct_mul()` (with masks) |
|---|---|---|
| Clang 21.1, `-O0` | a conditional jump on `b & 1`: depends on the data | only the loop's jumps |
| Clang 21.1, `-O2` | no data-dependent jump: masks for the `if`, a conditional move (`cmov`) for `xtime` | no data-dependent jump |
| GCC 15, `-O2` | masks for the `if`, a `cmov` for `xtime`; the only jump is the loop counter | no data-dependent jump |

So the readable code *happens* to be branch-free with these optimising compilers, but not without optimisation, and the next compiler version or another processor may differ. A `cmov` runs in constant time on current x86 processors, but no standard promises that either. The S-box table is a different matter: no compiler can turn `aes_sbox[x]` into something that doesn't touch the address of entry x. Constant-time code has to be **checked**, not assumed:

- Look at the generated machine code: `clang -O2 -S -Isrc -Iinclude src/constant_time.c` and search for conditional jumps (`je`, `jne`, ...). Jumps that only depend on loop counters are fine.
- Use tools that check it for you: [dudect](https://github.com/oreparaz/dudect) measures timing statistically, and checkers built on Valgrind (such as ctgrind and TIMECOP) mark secret data as "uninitialised" so every branch or address that depends on it is reported.

## What real implementations do

- **Hardware AES instructions** (AES-NI on x86, the ARMv8 Cryptography Extensions) perform AES round operations in hardware, very fast, and are designed to avoid the secret-dependent timing leaks of software table lookups. They still do not protect against physical side channels such as power analysis or fault attacks.
- **Bitslicing** (Käsper and Schwabe, 2009) rewrites AES as logic operations on many blocks at once, with no tables at all. It's fast and constant time on CPUs without AES instructions.
- **Masking** splits every secret value into random shares that are processed separately, to defend against **power analysis** and electromagnetic leaks on smart cards and microcontrollers, where the attacker can measure the chip directly. Constant-time code alone doesn't stop those.

## Try it yourself

1. Run `mise run constant-time` (or the preset commands above) and check that every test passes.
2. Time the two builds yourself: encrypt 1 MiB in CTR mode with each, in a Release build. How big is the difference on your machine?
3. Compile [src/gf256.c](../src/gf256.c) and [src/constant_time.c](../src/constant_time.c) with `-O2 -S` using both GCC and Clang. Which functions contain conditional jumps?
4. Write `ct_select(mask, a, b)` that returns `a` if the mask is `0xff` and `b` if it is `0x00`, without a branch. (Hint: `(a & mask) | (b & ~mask)`.)
5. The tag comparison in `aes_gcm_decrypt()` and the padding check in `aes_pkcs7_unpad()` also avoid stopping early. Find the lines and explain which secret each one protects.

## Key takeaways

- A correct implementation can still leak its key through **timing**: table lookups and branches on secrets are the two classic leaks.
- Constant-time code has **no secret-dependent branches, memory addresses or variable-time instructions**.
- **Masks** replace `if`; **computing** the S-box from its definition replaces the table.
- The compiler gives no guarantee: check the machine code and use tools. Real libraries use hardware AES instructions or bitslicing.

---

[⬅ Chapter 15: GCM](15-gcm.md) | Next: [Chapter 17: Using AES safely ➡](17-using-aes-safely.md)
