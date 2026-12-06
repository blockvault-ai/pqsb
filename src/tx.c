#include "tx.h"

#include <string.h>

#include "buf.h"
#include "hash.h"
#include "pqsb.h"

#define PREIMAGE_MAX (4 + 32 + 32 + 36 + 3 + PQSB_SCRIPT_MAX + 8 + 4 + 32 + 4 + 4)
#define OUTPUTS_MAX (PQSB_MAX_OUTS * (8 + 1 + PQSB_OUT_SCRIPT_MAX))

/* Serialized outputs 0..n-1 (value, CompactSize length, script). */
static int write_outputs(pqsb_buf *b, const pqsb_tx *tx, size_t n) {
    size_t i;
    if (tx->n_out == 0 || tx->n_out > PQSB_MAX_OUTS || n > tx->n_out) {
        return PQSB_ERR_INTERNAL;
    }
    for (i = 0; i < n; i++) {
        if (tx->out[i].script_len > PQSB_OUT_SCRIPT_MAX) {
            return PQSB_ERR_INTERNAL;
        }
        pqsb_buf_u64le(b, tx->out[i].value);
        pqsb_buf_varint(b, tx->out[i].script_len);
        pqsb_buf_put(b, tx->out[i].script, tx->out[i].script_len);
    }
    return PQSB_OK;
}

static void write_outpoint(pqsb_buf *b, const pqsb_tx *tx) {
    pqsb_buf_put(b, tx->prev_txid, 32);
    pqsb_buf_u32le(b, tx->prev_vout);
}

/* BIP143 preimage up to and including nSequence: everything before hashOutputs. */
static int write_sighash_prefix(pqsb_buf *b, const pqsb_tx *tx,
                                const uint8_t *script_code, size_t code_len) {
    uint8_t outpoint[36];
    uint8_t seq[4];
    uint8_t hash_prevouts[32];
    uint8_t hash_sequence[32];
    pqsb_buf t;

    pqsb_buf_init(&t, outpoint, sizeof outpoint);
    write_outpoint(&t, tx);
    pqsb_buf_init(&t, seq, sizeof seq);
    pqsb_buf_u32le(&t, tx->sequence);
    if (pqsb_sha256d(outpoint, sizeof outpoint, hash_prevouts) != PQSB_OK ||
        pqsb_sha256d(seq, sizeof seq, hash_sequence) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }

    pqsb_buf_u32le(b, tx->version);
    pqsb_buf_put(b, hash_prevouts, 32);
    pqsb_buf_put(b, hash_sequence, 32);
    pqsb_buf_put(b, outpoint, sizeof outpoint);
    pqsb_buf_varint(b, code_len);
    pqsb_buf_put(b, script_code, code_len);
    pqsb_buf_u64le(b, tx->prev_value);
    pqsb_buf_u32le(b, tx->sequence);
    return PQSB_OK;
}

int pqsb_tx_hash_outputs(const pqsb_tx *tx, uint8_t out[32]) {
    uint8_t raw[OUTPUTS_MAX];
    pqsb_buf b;

    pqsb_buf_init(&b, raw, sizeof raw);
    if (write_outputs(&b, tx, tx->n_out) != PQSB_OK || b.overflow) {
        return PQSB_ERR_INTERNAL;
    }
    return pqsb_sha256d(raw, b.len, out);
}

int pqsb_tx_sighash(const pqsb_tx *tx, const uint8_t hash_outputs[32],
                    const uint8_t *script_code, size_t code_len,
                    uint32_t hashtype, uint8_t out[32]) {
    uint8_t pre[PREIMAGE_MAX];
    pqsb_buf b;

    if (hashtype != PQSB_SIGHASH_ALL) {
        return PQSB_ERR_INTERNAL;
    }
    pqsb_buf_init(&b, pre, sizeof pre);
    if (write_sighash_prefix(&b, tx, script_code, code_len) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    pqsb_buf_put(&b, hash_outputs, 32);
    pqsb_buf_u32le(&b, tx->locktime);
    pqsb_buf_u32le(&b, hashtype);
    if (b.overflow) {
        return PQSB_ERR_INTERNAL;
    }
    return pqsb_sha256d(pre, b.len, out);
}

int pqsb_tx_context_digest(const pqsb_tx *tx, const pqsb_script *s, unsigned k, uint8_t out[32]) {
    uint8_t hash_outputs[32];
    const uint8_t *code;
    size_t code_len;

    if (pqsb_script_code(s, k, &code, &code_len) != PQSB_OK ||
        pqsb_tx_hash_outputs(tx, hash_outputs) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    return pqsb_tx_sighash(tx, hash_outputs, code, code_len, PQSB_SIGHASH_ALL, out);
}

void pqsb_tx_set_nonce_output(pqsb_tx *tx, size_t index, const uint8_t nonce[PQSB_NONCE_LEN]) {
    pqsb_txout *o = &tx->out[index];
    o->value = 0;
    o->script_len = PQSB_NONCE_SCRIPT_LEN;
    o->script[0] = 0x6a;
    o->script[1] = PQSB_NONCE_LEN;
    memcpy(o->script + 2, nonce, PQSB_NONCE_LEN);
}

static int is_nonce_output(const pqsb_txout *o) {
    return o->value == 0 && o->script_len == PQSB_NONCE_SCRIPT_LEN && o->script[0] == 0x6a &&
           o->script[1] == PQSB_NONCE_LEN;
}

int pqsb_tx_ends_with_nonce(const pqsb_tx *tx) {
    return tx->n_out >= 1 && tx->n_out <= PQSB_MAX_OUTS && is_nonce_output(&tx->out[tx->n_out - 1]);
}

int pqsb_nonce_derive(const uint8_t key[PQSB_NONCE_KEY_LEN], uint64_t counter,
                      uint8_t nonce[PQSB_NONCE_LEN]) {
    uint8_t msg[PQSB_NONCE_KEY_LEN + 8];
    unsigned i;
    int rc;
    memcpy(msg, key, PQSB_NONCE_KEY_LEN);
    for (i = 0; i < 8; i++) {
        msg[PQSB_NONCE_KEY_LEN + i] = (uint8_t)(counter >> (8 * (7 - i)));
    }
    rc = pqsb_sha256(msg, sizeof msg, nonce);
    pqsb_zeroize(msg, sizeof msg);
    return rc;
}

int pqsb_plan_init(pqsb_digest_plan *plan, const pqsb_tx *tx, const pqsb_script *s) {
    uint8_t raw[OUTPUTS_MAX];
    uint8_t pre[PREIMAGE_MAX];
    pqsb_buf b;
    unsigned k;
    int rc = PQSB_OK;

    mbedtls_sha256_init(&plan->outputs);
    for (k = 0; k <= PQSB_H; k++) {
        mbedtls_sha256_init(&plan->context[k]);
    }
    if (!pqsb_tx_ends_with_nonce(tx)) {
        return PQSB_ERR_PARAM;
    }

    /* Outputs before the nonce, then the nonce output header. */
    pqsb_buf_init(&b, raw, sizeof raw);
    if (write_outputs(&b, tx, tx->n_out - 1) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    pqsb_buf_u64le(&b, 0);
    pqsb_buf_varint(&b, PQSB_NONCE_SCRIPT_LEN);
    pqsb_buf_u8(&b, 0x6a);
    pqsb_buf_u8(&b, PQSB_NONCE_LEN);
    if (b.overflow || mbedtls_sha256_starts(&plan->outputs, 0) != 0 ||
        mbedtls_sha256_update(&plan->outputs, raw, b.len) != 0) {
        return PQSB_ERR_INTERNAL;
    }

    for (k = 0; rc == PQSB_OK && k <= PQSB_H; k++) {
        const uint8_t *code;
        size_t code_len;
        pqsb_buf_init(&b, pre, sizeof pre);
        if (pqsb_script_code(s, k, &code, &code_len) != PQSB_OK ||
            write_sighash_prefix(&b, tx, code, code_len) != PQSB_OK || b.overflow ||
            mbedtls_sha256_starts(&plan->context[k], 0) != 0 ||
            mbedtls_sha256_update(&plan->context[k], pre, b.len) != 0) {
            rc = PQSB_ERR_INTERNAL;
        }
    }

    pqsb_buf_init(&b, plan->tail, sizeof plan->tail);
    pqsb_buf_u32le(&b, tx->locktime);
    pqsb_buf_u32le(&b, PQSB_SIGHASH_ALL);
    return rc;
}

/* SHA256(SHA256(state || tail)) from a cloned midstate. */
static int finish_double(const mbedtls_sha256_context *state, const uint8_t *tail1, size_t len1,
                         const uint8_t *tail2, size_t len2, uint8_t out[32]) {
    mbedtls_sha256_context c;
    uint8_t inner[32];
    int rc = PQSB_ERR_INTERNAL;

    mbedtls_sha256_init(&c);
    mbedtls_sha256_clone(&c, state);
    if (mbedtls_sha256_update(&c, tail1, len1) == 0 &&
        (len2 == 0 || mbedtls_sha256_update(&c, tail2, len2) == 0) &&
        mbedtls_sha256_finish(&c, inner) == 0) {
        rc = pqsb_sha256(inner, sizeof inner, out);
    }
    mbedtls_sha256_free(&c);
    return rc;
}

int pqsb_plan_hash_outputs(const pqsb_digest_plan *plan, const uint8_t nonce[PQSB_NONCE_LEN],
                           uint8_t hash_outputs[32]) {
    return finish_double(&plan->outputs, nonce, PQSB_NONCE_LEN, NULL, 0, hash_outputs);
}

int pqsb_plan_digest(const pqsb_digest_plan *plan, const uint8_t hash_outputs[32], unsigned k,
                     uint8_t out[32]) {
    if (k > PQSB_H) {
        return PQSB_ERR_INTERNAL;
    }
    return finish_double(&plan->context[k], hash_outputs, 32, plan->tail, sizeof plan->tail, out);
}

void pqsb_plan_free(pqsb_digest_plan *plan) {
    unsigned k;
    mbedtls_sha256_free(&plan->outputs);
    for (k = 0; k <= PQSB_H; k++) {
        mbedtls_sha256_free(&plan->context[k]);
    }
}

static int write_body(pqsb_buf *b, const pqsb_tx *tx, const pqsb_item *witness, size_t n_wit) {
    size_t i;
    pqsb_buf_u32le(b, tx->version);
    if (witness != NULL) {
        pqsb_buf_u8(b, 0x00);
        pqsb_buf_u8(b, 0x01);
    }
    pqsb_buf_varint(b, 1);
    write_outpoint(b, tx);
    pqsb_buf_varint(b, 0);
    pqsb_buf_u32le(b, tx->sequence);
    pqsb_buf_varint(b, tx->n_out);
    if (write_outputs(b, tx, tx->n_out) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    if (witness != NULL) {
        pqsb_buf_varint(b, n_wit);
        for (i = 0; i < n_wit; i++) {
            pqsb_buf_varint(b, witness[i].len);
            pqsb_buf_put(b, witness[i].data, witness[i].len);
        }
    }
    pqsb_buf_u32le(b, tx->locktime);
    return b->overflow ? PQSB_ERR_INTERNAL : PQSB_OK;
}

int pqsb_tx_serialize(const pqsb_tx *tx, const pqsb_item *witness, size_t n_wit,
                      uint8_t *out, size_t cap, size_t *len) {
    pqsb_buf b;
    if (witness == NULL || n_wit == 0) {
        return PQSB_ERR_PARAM;
    }
    pqsb_buf_init(&b, out, cap);
    if (write_body(&b, tx, witness, n_wit) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    *len = b.len;
    return PQSB_OK;
}

int pqsb_tx_weight(const pqsb_tx *tx, const pqsb_item *witness, size_t n_wit, uint32_t *weight) {
    pqsb_buf base;
    pqsb_buf total;
    if (witness == NULL || n_wit == 0) {
        return PQSB_ERR_PARAM;
    }
    pqsb_buf_init_count(&base);
    pqsb_buf_init_count(&total);
    if (write_body(&base, tx, NULL, 0) != PQSB_OK || write_body(&total, tx, witness, n_wit) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    *weight = (uint32_t)(3 * base.len + total.len);
    return PQSB_OK;
}

int pqsb_tx_txid(const pqsb_tx *tx, uint8_t txid[32]) {
    uint8_t raw[64 + OUTPUTS_MAX];
    pqsb_buf b;
    pqsb_buf_init(&b, raw, sizeof raw);
    if (write_body(&b, tx, NULL, 0) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    return pqsb_sha256d(raw, b.len, txid);
}
