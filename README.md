# AES Implementation in C: Learn AES Step by Step

[![CI](https://github.com/m3y54m/aes-in-c/actions/workflows/ci.yml/badge.svg)](https://github.com/m3y54m/aes-in-c/actions/workflows/ci.yml)
[![Static Analysis](https://github.com/m3y54m/aes-in-c/actions/workflows/static-analysis.yml/badge.svg)](https://github.com/m3y54m/aes-in-c/actions/workflows/static-analysis.yml)

A small, readable implementation of the **Advanced Encryption Standard (AES)** in C, together with a **step-by-step course** that explains every part of the algorithm, from "what is encryption?" to the finite field math behind the S-box.

Every building block of AES lives in its own short source file, has its own chapter, and is tested against the numbers printed in the official standard (FIPS-197). A tracing tool prints the state after every single step, so you can watch AES work.

> [!CAUTION]
> This code is for **EDUCATION ONLY** and is **NOT SAFE** for protecting real data. It encrypts a single block, has no mode of operation or authentication, and is not hardened against side-channel attacks. See [Chapter 12: Using AES safely](docs/12-using-aes-safely.md) for what to use instead.

## Start learning

👉 **[Open the course](docs/README.md)**

| Part | Chapters |
|------|----------|
| **I. Foundations** | [1. Cryptography basics](docs/01-cryptography-basics.md) · [2. AES at a glance](docs/02-aes-at-a-glance.md) · [3. Bytes, words and the state](docs/03-bytes-and-the-state.md) · [4. Finite field math](docs/04-finite-field-math.md) |
| **II. The four round steps** | [5. SubBytes](docs/05-subbytes.md) · [6. ShiftRows](docs/06-shiftrows.md) · [7. MixColumns](docs/07-mixcolumns.md) · [8. AddRoundKey](docs/08-addroundkey.md) |
| **III. Putting it together** | [9. Key expansion](docs/09-key-expansion.md) · [10. Encryption](docs/10-encryption.md) · [11. Decryption](docs/11-decryption.md) |
| **IV. The real world** | [12. Using AES safely](docs/12-using-aes-safely.md) · [Glossary and references](docs/glossary.md) |

## Quick start

You need a C compiler and [CMake](https://cmake.org/) 3.13 or newer. The project is developed and checked with **Clang** (version 21 in CI), and also builds with GCC and Apple Clang.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Then watch AES encrypt a block, step by step:

```sh
./build/aes_trace                                   # the FIPS-197 Appendix B example
./build/aes_trace <key-hex> [<plaintext-hex>]       # your own 128/192/256-bit key and block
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

## Project structure

The source code is organised so that **each file matches one chapter** of the course:

```
.
├── docs/                     The course (start at docs/README.md)
│   └── images/               SVG diagrams and the script that generates them
├── include/
│   └── aes.h                 Public API: aes_encrypt(), aes_decrypt(), aes_expand_key()
├── src/
│   ├── aes_internal.h        Declarations of all the building blocks
│   ├── gf256.c               Ch. 4   Finite field GF(2^8) arithmetic
│   ├── sub_bytes.c           Ch. 5   S-box and SubBytes
│   ├── shift_rows.c          Ch. 6   ShiftRows
│   ├── mix_columns.c         Ch. 7   MixColumns
│   ├── add_round_key.c       Ch. 8   AddRoundKey
│   ├── key_expansion.c       Ch. 9   Key expansion
│   └── aes.c                 Ch. 3, 10, 11   State mapping, cipher, inverse cipher, public API
├── examples/
│   └── aes_trace.c           Prints the state after every step of every round
├── .github/
│   ├── workflows/            CI: build and test, sanitizers, docs, static analysis
│   ├── actions/setup-llvm/   Installs the pinned Clang/LLVM version used by CI
│   └── scripts/              check_docs.py: finds broken links in the Markdown files
├── tests/
│   ├── test_steps.c          Tests each building block (FIPS-197 Appendices A and B)
│   └── test_aes.c            Whole-block known-answer tests (FIPS-197 Appendix C)
├── CMakeLists.txt            Build configuration (library, example, tests)
├── toolchain-gcc.cmake       CMake toolchain files for GCC and Clang
├── toolchain-clang.cmake
└── .vscode/cmake-kits.json   CMake kits for the VS Code CMake Tools extension
```

## Continuous integration

Every push and pull request runs the checks below on GitHub Actions. Open a run and look at the **Summary** page: each job explains what it checks and why, and the main build job prints a complete AES trace.

| Workflow | Job | What it teaches |
|----------|-----|-----------------|
| [CI](.github/workflows/ci.yml) | Build and test with Clang 21 (Debug and Release), Apple Clang on macOS and GCC | The code is portable standard C and passes the FIPS-197 tests with every compiler, with all warnings treated as errors |
| | Sanitizers (AddressSanitizer + UndefinedBehaviorSanitizer) | C doesn't check array bounds or overflow at run time; these tools do |
| | Documentation | No broken links, and the diagrams match the generator script |
| [Static Analysis](.github/workflows/static-analysis.yml) | clang-format | Consistent formatting, defined in [.clang-format](.clang-format) |
| | clang-tidy | Known bug patterns, configured (with reasons) in [.clang-tidy](.clang-tidy) |
| | Clang Static Analyzer | Bugs found by simulating every path through the code |

You can run the same checks locally (with Clang 21 installed as `clang-21` etc.):

```sh
# Build and test with Clang
cmake -S . -B build -DCMAKE_C_COMPILER=clang-21 -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build && ctest --test-dir build --output-on-failure

# Sanitizers
cmake -S . -B build-asan -DCMAKE_C_COMPILER=clang-21 -DCMAKE_BUILD_TYPE=Debug \
  "-DCMAKE_C_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
  "-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined"
cmake --build build-asan && ctest --test-dir build-asan --output-on-failure

# Static analysis
git ls-files '*.c' '*.h' | xargs clang-format-21 --dry-run --Werror
run-clang-tidy-21 -p build -quiet
scan-build-21 --use-cc=clang-21 cmake -S . -B build-analyzer
scan-build-21 --use-cc=clang-21 --status-bugs cmake --build build-analyzer

# Documentation
python3 .github/scripts/check_docs.py
python3 docs/images/generate_diagrams.py && git diff --exit-code docs/images
```

## Credits

The original text was based on a tutorial previously available on progressive-coding.com, which is no longer online ([archived copy](https://web.archive.org/web/20071225102048/http://www.progressive-coding.com/tutorial.php?id=0), [older version on cboard.cprogramming.com](https://cboard.cprogramming.com/c-programming/87805-%5Btutorial%5D-implementing-advanced-encryption-standard.html)). It has since been revised, illustrated, reorganised into a course and checked against FIPS-197. See the [references](docs/glossary.md#references) for further reading.

## License

MIT. See [LICENSE](LICENSE).
