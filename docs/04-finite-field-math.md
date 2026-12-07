# Chapter 4: Finite Field Math, GF(2⁸)

> **Goals:** understand the special "byte arithmetic" that AES uses for SubBytes and MixColumns: how to add, multiply and invert bytes in the finite field GF(2⁸).

> [!TIP]
> This is the most mathematical chapter. If it feels heavy, skim it, remember the three rules in the summary at the end, and treat `gf_mul()` as a black box for now. Come back when you reach [MixColumns](07-mixcolumns.md).

## Why do we need special arithmetic?

AES needs to "multiply" bytes in MixColumns and "invert" bytes in the S-box. Two requirements:

1. **The result must fit in a byte** (0-255).
2. **Every operation must be reversible**, or decryption would be impossible.

Ordinary arithmetic *modulo 256* fails requirement 2. For example `2 × 128 = 256 ≡ 0 (mod 256)` and `2 × 0 = 0` too, so multiplying by 2 loses information: you can't tell whether you started with 0 or 128. In math terms, 2 has no inverse modulo 256.

### Example: clock arithmetic

You already know a kind of "wrap-around" arithmetic: the clock. On a 12-hour clock, 9 o'clock + 5 hours = 2 o'clock. Results never leave the set {0, ..., 11}. That solves requirement 1, but look at multiplication by 2 on the 12-hour clock:

```
2 × 1 = 2        2 × 7 = 14 = 2   (same result: we can't tell 1 and 7 apart)
2 × 6 = 12 = 0   (a non-zero number times 2 gives zero)
```

Information is lost, just like modulo 256. Now use a clock with a **prime** number of positions, like the 7 days of the week, and multiply by 3:

```
x       1  2  3  4  5  6
3 × x   3  6  2  5  1  4     (mod 7)
```

Every result appears exactly once: multiplying by 3 just **shuffles** the non-zero numbers, so it can always be undone. In fact multiplying by 5 undoes it, because 3 × 5 = 15 = 1 (mod 7): **5 is the inverse of 3**. With a prime modulus, every non-zero number has such an inverse.

That's exactly the property we want for bytes. But 256 is not prime, so plain "bytes modulo 256" can't work. We need a different construction that behaves like the prime clock but has exactly 256 elements.

A **finite field** is a finite set of numbers with addition and multiplication where everything behaves "nicely": in particular, **every non-zero element has a multiplicative inverse**. There is exactly one field (up to relabelling) with 256 elements, called **GF(2⁸)** (Galois Field, after Évariste Galois). Its 256 elements are just the 256 byte values, with new rules for `+` and `×`.

## Bytes as polynomials

The trick is to see a byte's bits as the coefficients of a polynomial in a variable `x`:

```
{57} = 0101 0111 = 0·x⁷ + 1·x⁶ + 0·x⁵ + 1·x⁴ + 0·x³ + 1·x² + 1·x + 1
                 = x⁶ + x⁴ + x² + x + 1
```

The coefficients are bits, and bit arithmetic wraps around: **1 + 1 = 0**. We never evaluate `x`; it is just a placeholder that marks bit positions.

![The bits of {57} as the coefficients of the polynomial x^6 + x^4 + x^2 + x + 1](images/byte-polynomial.svg)

## Addition is XOR

Add polynomials term by term. Since 1 + 1 = 0, matching terms cancel:

```
  (x⁶ + x⁴ + x² + x + 1)        {57}
+ (x⁷ +           x + 1)        {83}
= x⁷ + x⁶ + x⁴ + x²             {d4}
```

That is exactly bitwise XOR: `0x57 ^ 0x83 = 0xd4`. No carries, ever.

> 💡 **Everyday picture: a calculator with a broken carry.** Ordinary addition gives `0x57 + 0x83 = 0xda`: in the lowest bit, 1 + 1 = 2 produces a carry into the next column. In GF(2⁸) there are no carries: each bit column is added on its own and 1 + 1 just gives 0. That is why the result is `0xd4` instead.

Because `a + a = 0` for every `a`, **subtraction is the same as addition**: `a - b = a + b = a ⊕ b`.

```c
uint8_t gf_add(uint8_t a, uint8_t b)
{
    // Adding polynomials with coefficients mod 2 means 1 + 1 = 0: exactly XOR.
    return a ^ b;
}
```

## Multiplication: multiply, then reduce

To multiply, multiply the polynomials normally (with 1 + 1 = 0), then take the **remainder** after dividing by a fixed polynomial of degree 8, so the result has degree 7 or less and fits in a byte. AES uses

```
m(x) = x⁸ + x⁴ + x³ + x + 1        (binary 1 0001 1011 = 0x11b)
```

`m(x)` is **irreducible**: it can't be factored into smaller polynomials, a bit like a prime number. That is precisely what guarantees every non-zero element has an inverse.

### Worked example: {57} • {83} = {c1}

This example is from FIPS-197 section 4.2.

```
(x⁶ + x⁴ + x² + x + 1) × (x⁷ + x + 1)
  = x¹³ + x¹¹ + x⁹ + x⁸ + x⁷        (everything × x⁷)
  + x⁷ + x⁵ + x³ + x² + x           (everything × x)
  + x⁶ + x⁴ + x² + x + 1            (everything × 1)
  = x¹³ + x¹¹ + x⁹ + x⁸ + x⁶ + x⁵ + x⁴ + x³ + 1      (pairs cancel: x⁷, x², x)
```

The remainder of dividing that by `m(x)` is `x⁷ + x⁶ + 1` = `1100 0001` = **{c1}**.

Doing polynomial long division by hand is tedious. Computers use a shortcut.

## A tiny field you can check by hand: GF(2²)

GF(2⁸) is too big to write out, but its little sibling **GF(2²)** works by exactly the same rules with 2-bit numbers (`0`, `1`, `2` = `x`, `3` = `x + 1`) and reduction polynomial `x² + x + 1`. Its rule "x² = x + 1" is the counterpart of AES's "x⁸ = x⁴ + x³ + x + 1". Its complete multiplication table:

| • | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| **0** | 0 | 0 | 0 | 0 |
| **1** | 0 | 1 | 2 | 3 |
| **2** | 0 | 2 | 3 | 1 |
| **3** | 0 | 3 | 1 | 2 |

For example `2 • 3 = x(x + 1) = x² + x = (x + 1) + x = 1`, so 2 and 3 are each other's inverses. Look at the rows for 1, 2 and 3: each one is a **shuffle** of {1, 2, 3}, just like the 7-day clock. Every non-zero element has an inverse, and nothing ever "collapses" to zero. GF(2⁸) is the same thing with 256 elements.

## The shortcut: xtime (multiply by x)

Multiplying by `x` (that is, by `{02}`) shifts every coefficient up by one: a **left shift by one bit**. Two cases:

- If the top bit (x⁷) was 0, the result still fits in 8 bits. Done.
- If the top bit was 1, the shift creates an `x⁸` term. Reduce by subtracting (= XORing) `m(x)`. The `x⁸` bit falls off the byte anyway, so in practice you **XOR with `0x1b`** (the lower 8 bits of `0x11b`).

![xtime: shifting {57} left gives {ae}; shifting {ae} left overflows, so the result 5c is XORed with 1b to give 47](images/xtime.svg)

> 💡 **Why `0x1b`? The clock again.** On a 12-hour clock "12 = 0", so anything that runs past 12 wraps around. In GF(2⁸), setting `m(x) = 0` gives the wrap-around rule **x⁸ = x⁴ + x³ + x + 1** (moving terms across the `=` doesn't change signs, since minus is plus). So when a bit falls off the top of the byte, it comes back in as `x⁴ + x³ + x + 1` = `0001 1011` = **`0x1b`**.

```c
uint8_t gf_xtime(uint8_t a)
{
    uint8_t shifted = (uint8_t)(a << 1);
    return (a & 0x80) ? (uint8_t)(shifted ^ GF_REDUCTION) : shifted;   // GF_REDUCTION = 0x1b
}
```

Repeated xtime gives multiplication by any power of two (FIPS-197 section 4.2.1):

| Expression | Calculation | Result |
|------------|-------------|--------|
| {57} • {02} | 0x57 << 1 = 0xae (top bit was 0) | {ae} |
| {57} • {04} | 0xae << 1 = 0x15c → 0x5c ⊕ 0x1b | {47} |
| {57} • {08} | 0x47 << 1 (top bit was 0) | {8e} |
| {57} • {10} | 0x8e << 1 = 0x11c → 0x1c ⊕ 0x1b | {07} |

### Any multiplication from xtime

Any byte `b` is a sum of powers of two, and multiplication distributes over addition. For example `{13} = {01} ⊕ {02} ⊕ {10}`, so:

```
{57} • {13} = {57}•{01} ⊕ {57}•{02} ⊕ {57}•{10}
            =   {57}    ⊕   {ae}    ⊕   {07}
            = {fe}
```

`gf_mul()` does exactly this: walk through the bits of `b` from lowest to highest, keep doubling `a` with xtime, and XOR it into the result whenever the current bit of `b` is set. (This is the binary "Russian peasant" multiplication you may know from integers, with XOR instead of `+`.)

```c
uint8_t gf_mul(uint8_t a, uint8_t b)
{
    // "Russian peasant" multiplication: for every bit i set in b, add a * x^i.
    // a is multiplied by x once per iteration, so it always holds a * x^i.
    uint8_t product = 0;
    for (int i = 0; i < BITS_PER_BYTE; i++)
    {
        if (b & 1)
            product ^= a;
        a = gf_xtime(a);
        b >>= 1;
    }
    return product;
}
```

## Inverses

For every byte `a ≠ 0` there is exactly one byte `a⁻¹` with `a • a⁻¹ = {01}`. For example `{53}⁻¹ = {ca}`, because `{53} • {ca} = {01}`.

How to compute it? The 255 non-zero elements form a group under multiplication, and a basic theorem of group theory says `a²⁵⁵ = 1` for all of them. So `a • a²⁵⁴ = 1`, which means **a⁻¹ = a²⁵⁴**. We compute that power with *square-and-multiply*:

```c
uint8_t gf_inv(uint8_t a)
{
    // a^255 = 1, therefore a^254 = a^-1. Computed with square-and-multiply.
    // For a = 0 this naturally returns 0, which is what AES requires.
    uint8_t  result   = 1;
    uint8_t  base     = a;
    unsigned exponent = 254;
    while (exponent)
    {
        if (exponent & 1)
            result = gf_mul(result, base);
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    return result;
}
```

`{00}` has no inverse; AES simply defines its "inverse" to be `{00}`.

The inverse is the heart of the S-box ([chapter 5](05-subbytes.md)). Multiplication by small constants is the heart of MixColumns ([chapter 7](07-mixcolumns.md)).

## In the code

All of this is in [src/gf256.c](../src/gf256.c). The tests in [tests/test_steps.c](../tests/test_steps.c) (`test_finite_field`) check every example from this chapter, and also check that `a • a⁻¹ = {01}` for all 255 non-zero bytes.

## Try it yourself

1. Compute `{57} • {04}` using `gf_xtime` twice. Check it against the table above.
2. By hand, compute `{02} • {87}`. (Hint: the top bit is set, so you need the `0x1b`.)
3. Using the "sum of powers of two" trick, compute `{03} • {bf}`. (You will meet this exact product in chapter 7. The answer is `{da}`.)
4. Add a line to `test_finite_field()` checking `gf_inv(0xca) == 0x53` and run the tests.

## Key takeaways

The three rules of GF(2⁸):

1. **Addition (and subtraction) = XOR.**
2. **Multiply by {02} = shift left by one, then XOR with `0x1b` if a bit fell off** (xtime). Every other multiplication is built from xtime and XOR.
3. **Every non-zero byte has an inverse**, which is what makes the S-box and MixColumns reversible.

---

[⬅ Chapter 3: Bytes, words and the state](03-bytes-and-the-state.md) | Next: [Chapter 5: SubBytes ➡](05-subbytes.md)
