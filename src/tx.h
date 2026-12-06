/*
 * Spend transaction model and BIP143 digests (SPEC.md 5).
 * One input (the vault outpoint), up to PQSB_MAX_OUTS outputs.
 */
#ifndef PQSB_TX_H
#define PQSB_TX_H

#include <stddef.h>
#include <stdint.h>

#include <mbedtls/sha256.h>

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

/* OP_RETURN <32-byte nonce>, value 0: the last output in opreturn mode (SPEC.md 5.3). */
#define PQSB_NONCE_LEN 32
#define PQSB_NONCE_SCRIPT_LEN (2 + PQSB_NONCE_LEN)

/* Sets output `index` to the nonce output carrying `nonce`. */
void pqsb_tx_set_nonce_output(pqsb_tx *tx, size_t index, const uint8_t nonce[PQSB_NONCE_LEN]);

/* 1 if the last output is a nonce output. */
int pqsb_tx_ends_with_nonce(const pqsb_tx *tx);

/*
 * Nonce of try `counter` (SPEC.md 5.3): SHA256(key || counter as 8 bytes
 * big-endian), one compression. The key is random per search and wiped, so
 * the released nonce reveals no nonce of a failed try.
 */
#define PQSB_NONCE_KEY_LEN 32
int pqsb_nonce_derive(const uint8_t key[PQSB_NONCE_KEY_LEN], uint64_t counter,
                      uint8_t nonce[PQSB_NONCE_LEN]);

/*
 * Digest plan for the search: every byte except the nonce is fixed, so the
 * SHA-256 state is absorbed once up to the nonce (outputs) and up to
 * hashOutputs (each context k). One try then costs only the tails.
 */
typedef struct {
    mbedtls_sha256_context outputs;
    mbedtls_sha256_context context[PQSB_H + 1];
    uint8_t tail[8];
} pqsb_digest_plan;

/* The last output of tx must be a nonce output (its nonce bytes are ignored). */
int pqsb_plan_init(pqsb_digest_plan *plan, const pqsb_tx *tx, const pqsb_script *s);
int pqsb_plan_hash_outputs(const pqsb_digest_plan *plan, const uint8_t nonce[PQSB_NONCE_LEN],
                           uint8_t hash_outputs[32]);
int pqsb_plan_digest(const pqsb_digest_plan *plan, const uint8_t hash_outputs[32], unsigned k,
                     uint8_t out[32]);
void pqsb_plan_free(pqsb_digest_plan *plan);

typedef struct {
    const uint8_t *data;
    size_t len;
} pqsb_item;

/* Segwit serialization with one witness for input 0 (BIP144). */
int pqsb_tx_serialize(const pqsb_tx *tx, const pqsb_item *witness, size_t n_wit,
                      uint8_t *out, size_t cap, size_t *len);

/* txid in serialization (internal) byte order: SHA256d of the non-witness form. */
int pqsb_tx_txid(const pqsb_tx *tx, uint8_t txid[32]);

/* BIP141 weight: 3 * (size without witness) + (size with witness). */
int pqsb_tx_weight(const pqsb_tx *tx, const pqsb_item *witness, size_t n_wit, uint32_t *weight);

#endif
