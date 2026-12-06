cmake_minimum_required(VERSION 3.16)
project(pqsb_core C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(PQSB_SANITIZE "Build host tests with ASan and UBSan" OFF)

# ---------------------------------------------------------------------------
# Vendored: bitcoin-core/secp256k1 (MIT). Core module only.
# ---------------------------------------------------------------------------
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(SECP256K1_INSTALL OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_ECDH OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_RECOVERY OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_EXTRAKEYS OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_SCHNORRSIG OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_MUSIG OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_ELLSWIFT OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_SILENTPAYMENTS OFF CACHE BOOL "" FORCE)
add_subdirectory(vendor/secp256k1 EXCLUDE_FROM_ALL)

# ---------------------------------------------------------------------------
# Vendored: Mbed TLS 3.6 LTS (Apache-2.0). Hash primitives only.
# ---------------------------------------------------------------------------
set(MBEDTLS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/vendor/mbedtls)
add_library(pqsb_mbedtls STATIC
  ${MBEDTLS_DIR}/library/sha256.c
  ${MBEDTLS_DIR}/library/ripemd160.c
  ${MBEDTLS_DIR}/library/md.c
  ${MBEDTLS_DIR}/library/hkdf.c
  ${MBEDTLS_DIR}/library/platform_util.c
  ${MBEDTLS_DIR}/library/constant_time.c
)
target_include_directories(pqsb_mbedtls
  PUBLIC ${MBEDTLS_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/config
  PRIVATE ${MBEDTLS_DIR}/library
)
target_compile_definitions(pqsb_mbedtls PUBLIC MBEDTLS_CONFIG_FILE="pqsb_mbedtls_config.h")

# ---------------------------------------------------------------------------
# pqsb-core
# ---------------------------------------------------------------------------
add_library(pqsb_core STATIC
  src/buf.c
  src/constants.c
  src/hash.c
  src/keys.c
  src/modq.c
  src/pool.c
  src/script.c
  src/search.c
  src/tx.c
  src/u256.c
  src/verify.c
)
target_include_directories(pqsb_core PUBLIC include PRIVATE src)
target_link_libraries(pqsb_core PUBLIC secp256k1 pqsb_mbedtls)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(pqsb_core PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror)
endif()

if(PQSB_SANITIZE)
  foreach(target pqsb_core pqsb_mbedtls secp256k1)
    target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
  endforeach()
endif()

# ---------------------------------------------------------------------------
# Tests: native on the host, node on Emscripten (crosscompiling emulator)
# ---------------------------------------------------------------------------
enable_testing()
file(READ tests/vectors/pins88_spend.hex PINS88_SPEND_HEX)
file(READ tests/vectors/pins88_funding.hex PINS88_FUNDING_HEX)
string(STRIP "${PINS88_SPEND_HEX}" PINS88_SPEND_HEX)
string(STRIP "${PINS88_FUNDING_HEX}" PINS88_FUNDING_HEX)
configure_file(tests/vectors.h.in ${CMAKE_CURRENT_BINARY_DIR}/generated/vectors.h @ONLY)

add_executable(pqsb_tests
  tests/spendcheck.c
  tests/test_core.c
  tests/test_keys.c
  tests/test_mainnet.c
  tests/test_pool.c
  tests/test_search.c
  tests/txparse.c
)
target_link_libraries(pqsb_tests PRIVATE pqsb_core)
target_include_directories(pqsb_tests PRIVATE src tests ${CMAKE_CURRENT_BINARY_DIR}/generated)
if(EMSCRIPTEN)
  # The repo package.json declares "type": "module"; emit CommonJS explicitly.
  set_target_properties(pqsb_tests PROPERTIES SUFFIX ".cjs")
endif()
if(PQSB_SANITIZE AND NOT EMSCRIPTEN)
  target_compile_options(pqsb_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(pqsb_tests PRIVATE -fsanitize=address,undefined)
endif()
add_test(NAME pqsb_tests COMMAND pqsb_tests)

# ---------------------------------------------------------------------------
# Test-only CLI for the Bitcoin Core regtest harness (tools/regtest.sh)
# ---------------------------------------------------------------------------
if(NOT EMSCRIPTEN)
  add_executable(pqsb_tool tools/pqsb_tool.c)
  target_link_libraries(pqsb_tool PRIVATE pqsb_core)
  target_include_directories(pqsb_tool PRIVATE src)
  if(PQSB_SANITIZE)
    target_compile_options(pqsb_tool PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(pqsb_tool PRIVATE -fsanitize=address,undefined)
  endif()
endif()
