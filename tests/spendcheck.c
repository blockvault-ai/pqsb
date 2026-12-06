#include "spendcheck.h"

#include <string.h>

#include <secp256k1.h>

#include "hash.h"
#include "test.h"

/* SPEC.md 4.3: 51 witness items including the script. */
#define N_WIT 51u

int spendcheck_verify_sig(tp_slice sig, const uint8_t *key, size_t key_len, const uint8_t digest[32]) {
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_ecdsa_signature s;
    secp256k1_pubkey p;
    int ok = 0;
    if (ctx != NULL && sig.len >= 2 && sig.data[sig.len - 1] == PQSB_SIGHASH_ALL &&
        secp256k1_ecdsa_signature_parse_der(ctx, &s, sig.data, sig.len - 1) &&
        secp256k1_ec_pubkey_parse(ctx, &p, key, key_len)) {
        ok = secp256k1_ecdsa_verify(ctx, &s, digest, &p);
    }
    if (ctx != NULL) {
        secp256k1_context_destroy(ctx);
    }
    return ok;
}

static int in_pool(const uint8_t pool[PQSB_N][PQSB_COMMIT_LEN], const uint8_t h[PQSB_COMMIT_LEN]) {
    unsigned i;
    for (i = 0; i < PQSB_N; i++) {
        if (memcmp(pool[i], h, PQSB_COMMIT_LEN) == 0) {
            return 1;
        }
    }
    return 0;
}

static void load_tx(const tp_tx *spend, uint64_t prev_value, pqsb_tx *tx) {
    size_t i;
    memset(tx, 0, sizeof *tx);
    tx->version = spend->version;
    memcpy(tx->prev_txid, spend->in[0].txid, 32);
    tx->prev_vout = spend->in[0].vout;
    tx->prev_value = prev_value;
    tx->sequence = spend->in[0].sequence;
    tx->locktime = spend->locktime;
    tx->n_out = spend->n_out;
    for (i = 0; i < spend->n_out && i < PQSB_MAX_OUTS; i++) {
        tx->out[i].value = spend->out[i].value;
        tx->out[i].script_len = spend->out[i].script.len;
        memcpy(tx->out[i].script, spend->out[i].script.data, spend->out[i].script.len);
    }
}

unsigned spendcheck_run(const tp_tx *spend, uint64_t prev_value, const uint8_t lengths[PQSB_H],
                        spendcheck_result *r) {
    const tp_slice *w;
    tp_slice wscript;
    uint8_t z[PQSB_H + 1][32];
    unsigned i;
    unsigned l;
    unsigned checks = 0;

    memset(r, 0, sizeof *r);
    CHECK(spend->n_in == 1 && spend->in[0].n_wit == N_WIT && spend->n_out <= PQSB_MAX_OUTS);
    if (spend->n_in != 1 || spend->in[0].n_wit != N_WIT || spend->n_out > PQSB_MAX_OUTS) {
        return 0;
    }
    w = spend->in[0].wit;
    wscript = w[N_WIT - 1];
    CHECK(wscript.len == PQSB_SCRIPT_LEN);
    if (wscript.len != PQSB_SCRIPT_LEN) {
        return 0;
    }

    /* Commitments are pushed C_79 first; pool[0] = C_1. */
    for (i = 0; i < PQSB_N; i++) {
        const uint8_t *p = wscript.data + i * (1 + PQSB_COMMIT_LEN);
        CHECK(p[0] == PQSB_COMMIT_LEN);
        memcpy(r->pool[PQSB_N - 1 - i], p + 1, PQSB_COMMIT_LEN);
    }
    memcpy(r->ordinary_pubkey, wscript.data + wscript.len - 1 - PQSB_PUBKEY_LEN, PQSB_PUBKEY_LEN);

    /* The builder reproduces the witness script byte for byte. */
    CHECK(pqsb_script_build(r->pool, lengths, r->ordinary_pubkey, &r->script) == 0);
    CHECK(r->script.len == wscript.len && memcmp(r->script.bytes, wscript.data, wscript.len) == 0);
    CHECK(r->script.ops == PQSB_SCRIPT_OPS);

    load_tx(spend, prev_value, &r->tx);
    for (i = 0; i <= PQSB_H; i++) {
        CHECK(pqsb_tx_context_digest(&r->tx, &r->script, i, z[i]) == 0);
    }
    if (spendcheck_verify_sig(w[0], r->ordinary_pubkey, PQSB_PUBKEY_LEN, z[PQSB_H])) {
        checks++;
    }

    /*
     * Witness groups, bottom to top: position 9 .. 5 as (T, A, S, B, j),
     * then positions 4 .. 1 as (tag, T, A, S, B, j).
     */
    for (l = 1; l <= PQSB_H; l++) {
        size_t base;
        tp_slice t, a, s, b;
        uint8_t h[PQSB_COMMIT_LEN];
        if (l > PQSB_C) {
            base = 1 + 5 * (PQSB_H - l);
        } else {
            base = 1 + 5 * (PQSB_H - PQSB_C) + 6 * (PQSB_C - l) + 1;
            CHECK(w[base - 1].len == PQSB_TAG_LEN);
            CHECK(pqsb_ripemd160(w[base - 1].data, w[base - 1].len, h) == 0 && in_pool(r->pool, h));
        }
        t = w[base];
        a = w[base + 1];
        s = w[base + 2];
        b = w[base + 3];
        CHECK(t.len == lengths[l - 1]);
        CHECK(s.len == PQSB_OPENING_LEN && s.data[0] == 0x30 && s.data[1] == 0x39);
        CHECK(pqsb_hash160(s.data, s.len, h) == 0 && in_pool(r->pool, h));
        checks += (unsigned)spendcheck_verify_sig(s, a.data, a.len, z[l - 1]);
        checks += (unsigned)spendcheck_verify_sig(t, b.data, b.len, z[l - 1]);
        checks += (unsigned)spendcheck_verify_sig(s, b.data, b.len, z[l]);
        checks += (unsigned)spendcheck_verify_sig(t, a.data, a.len, z[l]);
    }
    return checks;
}
