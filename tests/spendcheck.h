/*
 * Independent structural + ECDSA check of a serialized PQSB-segwit spend,
 * shared by the upstream vector and our own spends. It reads only the
 * parsed transaction: script from the witness, digests from BIP143.
 */
#ifndef PQSB_SPENDCHECK_H
#define PQSB_SPENDCHECK_H

#include <stdint.h>

#include "script.h"
#include "tx.h"
#include "txparse.h"

typedef struct {
    pqsb_script script;
    pqsb_tx tx;
    uint8_t pool[PQSB_N][PQSB_COMMIT_LEN];
    uint8_t ordinary_pubkey[PQSB_PUBKEY_LEN];
} spendcheck_result;

/* The parsed spend of input 0 as the core's transaction, with the value it spends. */
void spendcheck_load_tx(const tp_tx *spend, uint64_t prev_value, pqsb_tx *tx);

/* Returns the number of passing ECDSA checks: 4 * H + 1 = 33 for a valid spend. */
unsigned spendcheck_run(const tp_tx *spend, uint64_t prev_value, const uint8_t lengths[PQSB_H],
                        spendcheck_result *r);

/* 1 if sig (DER || 0x01) verifies under key for digest. */
int spendcheck_verify_sig(tp_slice sig, const uint8_t *key, size_t key_len, const uint8_t digest[32]);

#endif
