#include "tx.h"

#include "buf.h"
#include "hash.h"
#include "pqsb.h"

#define PREIMAGE_MAX (4 + 32 + 32 + 36 + 3 + PQSB_SCRIPT_MAX + 8 + 4 + 32 + 4 + 4)
#define OUTPUTS_MAX (PQSB_MAX_OUTS * (8 + 1 + PQSB_OUT_SCRIPT_MAX))

int pqsb_tx_hash_outputs(const pqsb_tx *tx, uint8_t out[32]) {
    uint8_t raw[OUTPUTS_MAX];
    pqsb_buf b;
    size_t i;

    if (tx->n_out == 0 || tx->n_out > PQSB_MAX_OUTS) {
        return PQSB_ERR_INTERNAL;
    }
    pqsb_buf_init(&b, raw, sizeof raw);
    for (i = 0; i < tx->n_out; i++) {
        if (tx->out[i].script_len > PQSB_OUT_SCRIPT_MAX) {
            return PQSB_ERR_INTERNAL;
        }
        pqsb_buf_u64le(&b, tx->out[i].value);
        pqsb_buf_varint(&b, tx->out[i].script_len);
        pqsb_buf_put(&b, tx->out[i].script, tx->out[i].script_len);
    }
    if (b.overflow) {
        return PQSB_ERR_INTERNAL;
    }
    return pqsb_sha256d(raw, b.len, out);
}

int pqsb_tx_sighash(const pqsb_tx *tx, const uint8_t hash_outputs[32],
                    const uint8_t *script_code, size_t code_len,
                    uint32_t hashtype, uint8_t out[32]) {
    uint8_t pre[PREIMAGE_MAX];
    uint8_t outpoint[36];
    uint8_t seq[4];
    uint8_t hash_prevouts[32];
    uint8_t hash_sequence[32];
    pqsb_buf b;

    if (hashtype != PQSB_SIGHASH_ALL) {
        return PQSB_ERR_INTERNAL;
    }

    pqsb_buf_init(&b, outpoint, sizeof outpoint);
    pqsb_buf_put(&b, tx->prev_txid, 32);
    pqsb_buf_u32le(&b, tx->prev_vout);
    pqsb_buf_init(&b, seq, sizeof seq);
    pqsb_buf_u32le(&b, tx->sequence);
    if (pqsb_sha256d(outpoint, sizeof outpoint, hash_prevouts) != PQSB_OK ||
        pqsb_sha256d(seq, sizeof seq, hash_sequence) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }

    pqsb_buf_init(&b, pre, sizeof pre);
    pqsb_buf_u32le(&b, tx->version);
    pqsb_buf_put(&b, hash_prevouts, 32);
    pqsb_buf_put(&b, hash_sequence, 32);
    pqsb_buf_put(&b, outpoint, sizeof outpoint);
    pqsb_buf_varint(&b, code_len);
    pqsb_buf_put(&b, script_code, code_len);
    pqsb_buf_u64le(&b, tx->prev_value);
    pqsb_buf_u32le(&b, tx->sequence);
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
