/*
 * Mandatory checks on a built spend before it leaves the core (SPEC.md 6.5).
 * Everything is recomputed from the witness that will be serialized, not
 * from the search state, and nothing here talks to a node.
 */
#ifndef PQSB_RELEASE_H
#define PQSB_RELEASE_H

#include <stdint.h>

#include <secp256k1.h>

#include "search.h"

/* Upper bounds of the variable witness items, for size estimates. */
#define PQSB_SIG_ORD_MAX 72

/*
 * PQSB_OK only if: the interpreter accepts the witness for script_pubkey,
 * the same witness with the payment lowered by 1 sat is rejected, the
 * witness reproduces the script's picks and leaves a forger no more than
 * PQSB_CAP arrangements, and the last output is the nonce output.
 * Otherwise PQSB_ERR_VERIFY.
 */
int pqsb_release_check(const secp256k1_context *ctx, const pqsb_spend *sp,
                       const uint8_t script_pubkey[34]);

/*
 * Largest weight a spend of this template can have at this level: the
 * ordinary signature at 72 bytes and every witness number as one byte.
 * tx must already end with the nonce output.
 */
int pqsb_release_weight_bound(const pqsb_tx *tx, unsigned level, uint32_t *weight);

#endif
