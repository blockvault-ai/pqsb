/*
 * Addition-only arithmetic modulo the group order q on 32-byte big-endian
 * values, for challenges and distances (SPEC.md 5.2, 6.1). Multiplication
 * mod q goes through libsecp256k1 instead. Inputs must already be < q.
 */
#ifndef PQSB_MODQ_H
#define PQSB_MODQ_H

#include <stdint.h>

/* Reduce a 256-bit digest integer once: z = int_be(h) mod q (2^256 < 2q). */
void pqsb_modq_reduce(uint8_t x[32]);

void pqsb_modq_add(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]);
void pqsb_modq_sub(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]);

/* out = q - a for a != 0, 0 for a == 0. */
void pqsb_modq_neg(uint8_t out[32], const uint8_t a[32]);

/* |x| in the symmetric range [-(q-1)/2, (q-1)/2] (SPEC.md 2). */
void pqsb_modq_abs(uint8_t out[32], const uint8_t x[32]);

int pqsb_modq_is_zero(const uint8_t x[32]);

#endif
