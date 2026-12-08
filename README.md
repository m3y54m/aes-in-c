# AES Implementation in C: Learn AES Step by Step

[![CI](https://github.com/m3y54m/aes-in-c/actions/workflows/ci.yml/badge.svg)](https://github.com/m3y54m/aes-in-c/actions/workflows/ci.yml)
[![Static Analysis](https://github.com/m3y54m/aes-in-c/actions/workflows/static-analysis.yml/badge.svg)](https://github.com/m3y54m/aes-in-c/actions/workflows/static-analysis.yml)
[![Website](https://github.com/m3y54m/aes-in-c/actions/workflows/pages.yml/badge.svg)](https://m3y54m.github.io/aes-in-c/)

[![Animation: the text "Two One Nine Two" is loaded into the AES state, goes through ten rounds of SubBytes, ShiftRows, MixColumns and AddRoundKey, and comes out as ciphertext](docs/images/aes-hero.gif)](docs/README.md)

A small, readable implementation of the **Advanced Encryption Standard (AES)** in C, together with a **step-by-step course** that explains every part of the algorithm, from "what is encryption?" to the finite field math behind the S-box, and on to the modes of operation (ECB, CBC, CTR and GCM) and the constant-time code that real systems need.

Every building block lives in its own short source file, has its own chapter, and is tested against the numbers printed in the official standards (FIPS-197, NIST SP 800-38A and the GCM specification). A tracing tool prints the state after every single step, so you can watch AES work, and a demo program shows what each mode protects against, and what it doesn't.

> [!CAUTION]
> This code is for **EDUCATION ONLY** and is **NOT SAFE** for protecting real data. It has not been audited, its default build is not hardened against side-channel attacks, and its API makes mistakes such as nonce reuse easy. See [Chapter 17: Using AES safely](docs/17-using-aes-safely.md) for what to use instead.

## Start learning

👉 **[Read the course on its website](https://m3y54m.github.io/aes-in-c/)**, with navigation and search, on any screen size, or **[read it here on GitHub](docs/README.md)**.

The course includes short [animated illustrations](animations/README.md) of
the AES building blocks, alongside static diagrams and worked examples.

| Part | Chapters |
|------|----------|
| **I. Foundations** | [1. Cryptography basics](docs/01-cryptography-basics.md)<br>[2. AES at a glance](docs/02-aes-at-a-glance.md)<br>[3. Bytes, words and the state](docs/03-bytes-and-the-state.md)<br>[4. Finite field math](docs/04-finite-field-math.md) |
| **II. The four round steps** | [5. SubBytes](docs/05-subbytes.md)<br>[6. ShiftRows](docs/06-shiftrows.md)<br>[7. MixColumns](docs/07-mixcolumns.md)<br>[8. AddRoundKey](docs/08-addroundkey.md) |
| **III. Putting it together** | [9. Key expansion](docs/09-key-expansion.md)<br>[10. Encryption](docs/10-encryption.md)<br>[11. Decryption](docs/11-decryption.md) |
| **IV. Modes of operation** | [12. The key context and ECB](docs/12-modes-and-ecb.md)<br>[13. CBC and padding](docs/13-cbc-and-padding.md)<br>[14. CTR mode](docs/14-ctr.md)<br>[15. GCM: authenticated encryption](docs/15-gcm.md) |
| **V. The real world** | [16. Constant-time AES](docs/16-constant-time.md)<br>[17. Using AES safely](docs/17-using-aes-safely.md)<br>[Glossary and references](docs/glossary.md) |

## Progress and roadmap

Everything the course implements, in the order it covers it. Each step has its own source file, its own chapter, and tests against the official test vectors.

### Done: the AES block cipher

- [x] Finite field arithmetic in GF(2⁸): addition, `xtime`, multiplication, inverse ([chapter 4](docs/04-finite-field-math.md))
- [x] SubBytes and the S-box, built from the GF(2⁸) inverse ([chapter 5](docs/05-subbytes.md))
- [x] ShiftRows ([chapter 6](docs/06-shiftrows.md))
- [x] MixColumns ([chapter 7](docs/07-mixcolumns.md))
- [x] AddRoundKey ([chapter 8](docs/08-addroundkey.md))
- [x] Key expansion for 128-, 192- and 256-bit keys ([chapter 9](docs/09-key-expansion.md))
- [x] Encryption of one 16-byte block ([chapter 10](docs/10-encryption.md))
- [x] Decryption of one 16-byte block ([chapter 11](docs/11-decryption.md))

### Done: modes of operation and hardening

- [x] Key context: expand the key once and reuse it for every block of a message ([chapter 12](docs/12-modes-and-ecb.md))
- [x] ECB mode: the naive approach, and why it leaks patterns ([chapter 12](docs/12-modes-and-ecb.md))
- [x] CBC mode: chaining blocks together, and padding messages that are not a whole number of blocks ([chapter 13](docs/13-cbc-and-padding.md))
- [x] CTR mode: turning AES into a stream cipher, so messages of any length need no padding ([chapter 14](docs/14-ctr.md))
- [x] GCM: CTR mode plus GHASH authentication in GF(2¹²⁸), so tampering is detected ([chapter 15](docs/15-gcm.md))
- [x] Constant-time S-box: computed instead of looked up, which removes the table-lookup leak that cache attacks use. Not a guarantee against every side channel ([chapter 16](docs/16-constant-time.md))

## Quick start

You need a C compiler and [CMake](https://cmake.org/) 3.25 or newer. The project is developed and checked with **Clang** (version 21 in CI), and also builds with GCC.

```sh
cmake --preset debug          # configure into build/ (presets: CMakePresets.json)
cmake --build --preset debug
ctest --preset debug
```

CMake picks the compiler from the `CC` environment variable, e.g. `CC=clang-21 cmake --preset debug`.

Then watch AES encrypt a block, step by step:

```sh
./build/aes_trace                                   # the FIPS-197 Appendix B example
./build/aes_trace <key-hex> [<plaintext-hex>]       # your own 128/192/256-bit key and block
./build/aes_modes [ecb|cbc|ctr|gcm]                 # what each mode of operation protects against
```

```
Round 1
  Start of round   After SubBytes   After ShiftRows  After MixColumns Round key
  19 a0 9a e9      d4 e0 b8 1e      d4 e0 b8 1e      04 e0 48 28      a0 88 23 2a
  3d f4 c6 f8      27 bf b4 41      bf b4 41 27      66 cb f8 06      fa 54 a3 6c
  e3 e2 8d 48      11 98 5d 52      5d 52 11 98      81 19 d3 26      fe 2c 39 76
  be 2b 2a 08      ae f1 e5 30      30 ae f1 e5      e5 9a 7a 4c      17 b1 39 05
```

## Using the library

The public API is in [include/aes.h](include/aes.h):

```c
#include "aes.h"

const uint8_t key[16]       = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                               0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
const uint8_t plaintext[16] = {0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
                               0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34};
uint8_t ciphertext[16], decrypted[16];

aes_encrypt(plaintext, ciphertext, key, AES_KEY_SIZE_128); // 39 25 84 1d 02 dc 09 fb ...
aes_decrypt(ciphertext, decrypted, key, AES_KEY_SIZE_128); // back to the plaintext
```

Both functions return `AES_SUCCESS` or an error code; `aes_error_to_string()` turns it into a message.

For messages longer than one block, expand the key once into a context and use a mode of operation. Authenticated encryption with GCM ([chapter 15](docs/15-gcm.md)):

```c
aes_context_t ctx;
aes_init(&ctx, key, AES_KEY_SIZE_128);   // expand the key once

uint8_t tag[AES_GCM_TAG_SIZE];
aes_gcm_encrypt(&ctx, nonce, AES_GCM_IV_SIZE, header, header_length, message, ciphertext, length, tag);

if (aes_gcm_decrypt(&ctx, nonce, AES_GCM_IV_SIZE, header, header_length, ciphertext, message, length, tag)
    != AES_SUCCESS)
    puts("rejected: the message was changed");

aes_clear(&ctx);                         // wipe the round keys
```

ECB, CBC (with PKCS#7 padding) and CTR are there too, for learning: see [include/aes.h](include/aes.h) and chapters [12](docs/12-modes-and-ecb.md) to [14](docs/14-ctr.md).

## Project structure

The source code is organised so that **each file matches one chapter** of the course:

```
.
├── docs/                     The course (start at docs/README.md)
│   └── images/               SVG diagrams, animated GIFs, the diagram generator and its fonts
├── site/                     The course website: Zensical configuration and site/prepare.py
├── animations/               Manim source for the animated GIFs (Python, managed with uv)
├── include/
│   └── aes.h                 Public API: one block, the key context, and the modes of operation
├── src/
│   ├── aes_internal.h        Declarations of all the building blocks
│   ├── gf256.c               Ch. 4   Finite field GF(2^8) arithmetic
│   ├── sub_bytes.c           Ch. 5   S-box and SubBytes
│   ├── shift_rows.c          Ch. 6   ShiftRows
│   ├── mix_columns.c         Ch. 7   MixColumns
│   ├── add_round_key.c       Ch. 8   AddRoundKey
│   ├── key_expansion.c       Ch. 9   Key expansion
│   ├── aes.c                 Ch. 3, 10-12   State mapping, cipher, inverse cipher, key context
│   ├── mode_ecb.c            Ch. 12  ECB mode
│   ├── mode_cbc.c            Ch. 13  CBC mode
│   ├── padding.c             Ch. 13  PKCS#7 padding
│   ├── mode_ctr.c            Ch. 14  CTR mode
│   ├── mode_gcm.c            Ch. 15  GCM mode and GHASH in GF(2^128)
│   └── constant_time.c       Ch. 16  S-box and multiplication without tables or secret branches
├── examples/
│   ├── aes_trace.c           Prints the state after every step of every round
│   └── aes_modes.c           Demonstrates what each mode of operation protects against
├── .github/
│   ├── workflows/            CI: build and test, sanitizers, docs, static analysis, animations, website
│   ├── actions/setup-llvm/   Installs the pinned Clang/LLVM version used by CI
│   └── scripts/              check_docs.py: finds broken links in the Markdown files
├── tests/
│   ├── test_steps.c          Tests each building block (FIPS-197 Appendices A and B)
│   ├── test_aes.c            Whole-block known-answer tests (FIPS-197 Appendix C)
│   ├── test_modes.c          Modes of operation (NIST SP 800-38A, GCM specification), padding
│   └── test_constant_time.c  Constant-time functions against the tables, for every input
├── CMakeLists.txt            Build configuration (library, example, tests)
├── CMakePresets.json         Build configurations: debug, release, sanitize, constant-time, analyzer
├── mise.toml                 Development tools, system packages and tasks (see below)
├── ruff.toml                 Python lint and format rules
└── .editorconfig             Indentation and line endings for every editor
```

## Continuous integration

Every push and pull request runs the checks below on GitHub Actions. Open a run and look at the **Summary** page: each job explains what it checks and why, and the main build job prints a complete AES trace.

| Workflow | Job | What it teaches |
|----------|-----|-----------------|
| [CI](.github/workflows/ci.yml) | Build and test with Clang 21 (Debug, Release and constant-time) and GCC | The code is portable standard C and passes the FIPS-197 and NIST tests with every compiler and with the constant-time S-box, with all warnings treated as errors |
| | Sanitizers (AddressSanitizer + UndefinedBehaviorSanitizer) | C doesn't check array bounds or overflow at run time; these tools do |
| | Documentation | No broken links, and the diagrams match the generator script |
| [Static Analysis](.github/workflows/static-analysis.yml) | clang-format | Consistent formatting, defined in [.clang-format](.clang-format) |
| | clang-tidy | Known bug patterns, configured (with reasons) in [.clang-tidy](.clang-tidy) |
| | Clang Static Analyzer | Bugs found by simulating every path through the code |
| | Cppcheck | A second, independent analyzer; its HTML report is attached to every run as an artifact |
| | Ruff | The Python helper scripts are consistently formatted and free of common mistakes |
| [Animations](.github/workflows/animations.yml) | Check and render | The animations show the bytes the C code really computes (runs only when they or the C code change) |
| [Website](.github/workflows/pages.yml) | Build and deploy | The course in `docs/` becomes the [website](https://m3y54m.github.io/aes-in-c/), with every link and anchor checked; pushes to `main` publish it on GitHub Pages |

## Development environment

The tools, system packages and common commands are declared in [mise.toml](mise.toml), so any
editor or terminal works the same way. Install [mise](https://mise.jdx.dev/getting-started.html),
then from the repository root:

```sh
mise trust               # allow mise to read this project's mise.toml
mise bootstrap           # Debian/Ubuntu: install Clang 21 and the other system packages,
                         # then the pinned CMake, uv and Ruff, then prepare the build
mise tasks               # list everything you can run
```

| Task | What it does |
|------|--------------|
| `mise run test` | Build the debug configuration in `build/` and run the tests |
| `mise run trace [KEY_HEX [PLAINTEXT_HEX]]` | Encrypt one block and print every step |
| `mise run release` / `mise run sanitize` | Build and test with optimisations / with ASan and UBSan |
| `mise run constant-time` | Build and test with the constant-time S-box of chapter 16 |
| `mise run format` | Format the C and Python sources in place |
| `mise run lint` | clang-format check, clang-tidy and Ruff |
| `mise run analyze` | Clang Static Analyzer, with an HTML report in `build-analyzer/report` |
| `mise run cppcheck` | Cppcheck, with an HTML report in `build/cppcheck/report` |
| `mise run docs` | Check links and that the SVG diagrams are up to date |
| `mise run test:animations` / `mise run render` | Check the animation data / render the GIFs |
| `mise run site` / `mise run site:serve` | Build the course website into `site/public/` / preview it on http://localhost:8000 |
| `mise run check` | Everything CI checks, in parallel |

On other systems, install Clang 21 (or set `CC` and `LLVM_VERSION` to the versions you have),
Python 3 and, for the animations, the packages listed in [animations/README.md](animations/README.md),
then run `mise install` instead of `mise bootstrap`. Without mise, the plain CMake
commands from the [quick start](#quick-start) work with the presets in [CMakePresets.json](CMakePresets.json).

## Credits

The original text was based on a tutorial previously available on progressive-coding.com, which is no longer online ([archived copy](https://web.archive.org/web/20071225102048/http://www.progressive-coding.com/tutorial.php?id=0), [older version on cboard.cprogramming.com](https://cboard.cprogramming.com/c-programming/87805-%5Btutorial%5D-implementing-advanced-encryption-standard.html)). It has since been revised, illustrated, reorganised into a course and checked against FIPS-197. See the [references](docs/glossary.md#references) for further reading.

## License

MIT. See [LICENSE](LICENSE).
