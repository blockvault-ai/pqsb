/*
 * Pool and pin rules on commitment indices only (SPEC.md 4.4, 6.3).
 * No secret enters here: indices are public once a spend is released,
 * so the same code checks our spends and public mainnet spends.
 */
#ifndef PQSB_POOL_H
#define PQSB_POOL_H

#include <stdint.h>

#include "params.h"

/*
 * Honest selection. entry[l] is the 0-based commitment index matched at
 * position l + 1. Returns 1 and fills the pool depths and the pin entries
 * when every pin exists and no pin is an entry needed by a later position.
 */
int pqsb_pool_honest(const uint8_t entry[PQSB_H], uint8_t depth[PQSB_H], uint8_t pin[PQSB_C]);

/*
 * X of SPEC.md 6.3: ordered tuples of opened entries a forger could place
 * at the pinned positions so that every pin lands on a tagged entry.
 * The spend has X * (H - C)! arrangements; release only when X == 1.
 */
unsigned pqsb_pool_pinned_tuples(const uint8_t entry[PQSB_H], const uint8_t pin[PQSB_C]);

#endif
