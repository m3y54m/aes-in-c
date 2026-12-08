cmake_minimum_required(VERSION 3.13)
project(aes_in_c VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Enable compiler warnings for better code quality
if(MSVC)
  # Microsoft Visual C++ compiler warnings
  # /W4 enables a high level of warnings. /WX treats warnings as errors.
  add_compile_options(/W4 /WX)
else()
  # GCC/Clang compiler warnings
  # -Wall -Wextra -Wpedantic enable a wide range of warnings.
  # -Werror treats warnings as errors.
  # -Wconversion and -Wsign-conversion warn about potentially unsafe type conversions.
  add_compile_options(-Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion)
endif()

# Library target: one source file per AES building block (see docs/)
add_library(aes STATIC
  src/gf256.c          # Chapter 4: finite field arithmetic
  src/sub_bytes.c      # Chapter 5: SubBytes
  src/shift_rows.c     # Chapter 6: ShiftRows
  src/mix_columns.c    # Chapter 7: MixColumns
  src/add_round_key.c  # Chapter 8: AddRoundKey
  src/key_expansion.c  # Chapter 9: key expansion
  src/aes.c            # Chapters 10-12: cipher, inverse cipher and key context
  src/mode_ecb.c       # Chapter 12: ECB mode
  src/mode_cbc.c       # Chapter 13: CBC mode
  src/padding.c        # Chapter 13: PKCS#7 padding
  src/mode_ctr.c       # Chapter 14: CTR mode
  src/mode_gcm.c       # Chapter 15: GCM mode
  src/constant_time.c  # Chapter 16: S-box and multiplication without secret-dependent lookups
)
target_include_directories(aes
  PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/include
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# Chapter 16: compute the S-box and MixColumns products instead of using tables
# and data-dependent branches. Slower, but no secret-dependent memory accesses.
option(AES_CONSTANT_TIME "Use the constant-time S-box and GF(2^8) multiplication (chapter 16)" OFF)
if(AES_CONSTANT_TIME)
  target_compile_definitions(aes PRIVATE AES_CONSTANT_TIME)
endif()

# Learning tool: prints the state after every step of every round
add_executable(aes_trace examples/aes_trace.c)
target_include_directories(aes_trace PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(aes_trace PRIVATE aes)

# Learning tool: demonstrations of the modes of operation (chapters 12 to 15)
add_executable(aes_modes examples/aes_modes.c)
target_link_libraries(aes_modes PRIVATE aes)

# Tests
enable_testing()

# Whole-block known-answer tests (FIPS-197 Appendix C)
add_executable(test_aes tests/test_aes.c)
target_link_libraries(test_aes PRIVATE aes)
add_test(NAME aes_tests COMMAND test_aes)

# Tests for each individual step (FIPS-197 Appendices A and B)
add_executable(test_steps tests/test_steps.c)
target_include_directories(test_steps PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_steps PRIVATE aes)
add_test(NAME aes_step_tests COMMAND test_steps)

# Tests for the modes of operation (NIST SP 800-38A and the GCM specification)
add_executable(test_modes tests/test_modes.c)
target_include_directories(test_modes PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_modes PRIVATE aes)
add_test(NAME aes_mode_tests COMMAND test_modes)

# Tests that the constant-time functions give exactly the same results as the tables (chapter 16)
add_executable(test_constant_time tests/test_constant_time.c)
target_include_directories(test_constant_time PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_constant_time PRIVATE aes)
add_test(NAME aes_constant_time_tests COMMAND test_constant_time)

add_test(NAME aes_trace_example COMMAND aes_trace)
add_test(NAME aes_modes_example COMMAND aes_modes)