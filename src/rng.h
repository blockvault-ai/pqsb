/*
 * Operating-system randomness (SPEC.md 5.3): getentropy(), which maps to
 * crypto.getRandomValues in the WASM build. No generator of our own.
 */
#ifndef PQSB_RNG_H
#define PQSB_RNG_H

#include <stddef.h>
#include <stdint.h>

/* Fills out with len <= 256 random bytes. PQSB_OK or PQSB_ERR_RANDOM. */
int pqsb_random(uint8_t *out, size_t len);

/* Two draws must be non-zero and differ. Catches a stubbed or broken source. */
int pqsb_random_selftest(void);

#endif
