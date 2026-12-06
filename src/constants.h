/*
 * Protocol constants of SPEC.md 2. Big-endian 32-byte scalars mod q.
 * Each value is re-derived and checked by pqsb_selftest().
 */
#ifndef PQSB_CONSTANTS_H
#define PQSB_CONSTANTS_H

#include <stdint.h>

/* q, the secp256k1 group order */
extern const uint8_t PQSB_Q[32];

/* kappa = (q + 1) / 2 = 2^-1 mod q */
extern const uint8_t PQSB_KAPPA[32];

/* r = x(kappa * G) mod q, 21-byte DER payload */
extern const uint8_t PQSB_R[32];

/* r^-1 mod q */
extern const uint8_t PQSB_R_INV[32];

#define PQSB_R_DER_LEN 21

/*
 * Known-answer tests of the hash primitives and a re-derivation of every
 * constant with libsecp256k1. PQSB_OK or PQSB_ERR_SELFTEST.
 */
int pqsb_core_selftest(void);

#endif
