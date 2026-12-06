/*
 * Script interpreter for the P2WSH input of a vault spend (SPEC.md 6.5).
 * Covers exactly the opcodes the lock uses and applies the consensus and
 * standardness rules that matter for it (MINIMALDATA, strict DER, low-s,
 * NULLFAIL, compressed keys, CLEANSTACK, 201 ops, 80-byte items).
 * Stricter than consensus by design: anything outside the lock fails.
 */
#ifndef PQSB_VERIFY_H
#define PQSB_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#include <secp256k1.h>

#include "tx.h"

#define PQSB_ERR_VERIFY (-4)

/*
 * witness[n_wit - 1] is the witness script; script_pubkey = OP_0 <32>.
 * Uses a static machine (22 KB, kept off the WASM stack): not reentrant.
 */
int pqsb_verify_spend(const secp256k1_context *ctx, const pqsb_tx *tx,
                      const pqsb_item *witness, size_t n_wit, const uint8_t script_pubkey[34]);

#endif
