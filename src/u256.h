/*
 * Plain 256-bit unsigned integers as 32-byte big-endian arrays.
 * Only add, sub, compare and multiply by a small factor: no division,
 * no modular reduction (SPEC.md 3.1). Modular scalar work uses libsecp256k1.
 * Not constant time in the carry chain length; inputs are fixed-size.
 */
#ifndef PQSB_U256_H
#define PQSB_U256_H

#include <stdint.h>

/* out = a + b, returns the carry out (0 or 1). out may alias a or b. */
unsigned pqsb_u256_add(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]);

/* out = a - b, returns the borrow out (0 or 1). out may alias a or b. */
unsigned pqsb_u256_sub(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]);

/* out = a * m, returns the overflow above 2^256. out may alias a. */
uint32_t pqsb_u256_mul_u32(uint8_t out[32], const uint8_t a[32], uint32_t m);

/* -1, 0, 1 as a <, ==, > b. */
int pqsb_u256_cmp(const uint8_t a[32], const uint8_t b[32]);

/* out = v, for small constants. */
void pqsb_u256_from_u32(uint8_t out[32], uint32_t v);

#endif
