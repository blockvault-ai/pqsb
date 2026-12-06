/*
 * Spend transaction model and BIP143 digests (SPEC.md 5).
 * One input (the vault outpoint), up to PQSB_MAX_OUTS outputs.
 */
#ifndef PQSB_TX_H
#define PQSB_TX_H

#include <stddef.h>
#include <stdint.h>

#include "script.h"

#define PQSB_MAX_OUTS 4
#define PQSB_OUT_SCRIPT_MAX 64
#define PQSB_SIGHASH_ALL 1u

typedef struct {
    uint64_t value;
    size_t script_len;
    uint8_t script[PQSB_OUT_SCRIPT_MAX];
} pqsb_txout;

typedef struct {
    uint32_t version;
    /* Previous txid in serialization (little-endian) byte order. */
    uint8_t prev_txid[32];
    uint32_t prev_vout;
    uint64_t prev_value;
    uint32_t sequence;
    size_t n_out;
    pqsb_txout out[PQSB_MAX_OUTS];
    uint32_t locktime;
} pqsb_tx;

/* SHA256d of the serialized outputs. */
int pqsb_tx_hash_outputs(const pqsb_tx *tx, uint8_t out[32]);

/* BIP143 signature hash for input 0 with the given scriptCode. */
int pqsb_tx_sighash(const pqsb_tx *tx, const uint8_t hash_outputs[32],
                    const uint8_t *script_code, size_t code_len,
                    uint32_t hashtype, uint8_t out[32]);

/* z_k of SPEC.md 5.2: SIGHASH_ALL digest at context k = 0..H. */
int pqsb_tx_context_digest(const pqsb_tx *tx, const pqsb_script *s, unsigned k, uint8_t out[32]);

#endif
