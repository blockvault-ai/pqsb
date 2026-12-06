/*
 * Mainnet vector: the public 88-bit PQSB-segwit spend (SPEC.md 10).
 * Uses chain data only. Checks that our script builder, BIP143 digests and
 * the ECDSA relations of SPEC.md 5.2 reproduce a spend accepted by Bitcoin.
 */
#include <stdio.h>
#include <string.h>

#include <secp256k1.h>

#include "hash.h"
#include "script.h"
#include "test.h"
#include "tx.h"
#include "txparse.h"
#include "vectors.h"

#define VOUT_FUNDING 11u
#define N_WIT 51u

static uint8_t spend_raw[8192];
static uint8_t funding_raw[2048];
static tp_tx spend;
static tp_tx funding;

static int verify_sig(const secp256k1_context *ctx, tp_slice sig, tp_slice key, const uint8_t digest[32]) {
    secp256k1_ecdsa_signature s;
    secp256k1_pubkey p;
    if (sig.len < 2 || sig.data[sig.len - 1] != PQSB_SIGHASH_ALL) {
        return 0;
    }
    if (!secp256k1_ecdsa_signature_parse_der(ctx, &s, sig.data, sig.len - 1) ||
        !secp256k1_ec_pubkey_parse(ctx, &p, key.data, key.len)) {
        return 0;
    }
    return secp256k1_ecdsa_verify(ctx, &s, digest, &p);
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

static void load_tx_template(pqsb_tx *tx) {
    size_t i;
    memset(tx, 0, sizeof *tx);
    tx->version = spend.version;
    memcpy(tx->prev_txid, spend.in[0].txid, 32);
    tx->prev_vout = spend.in[0].vout;
    tx->prev_value = funding.out[VOUT_FUNDING].value;
    tx->sequence = spend.in[0].sequence;
    tx->locktime = spend.locktime;
    tx->n_out = spend.n_out;
    for (i = 0; i < spend.n_out; i++) {
        tx->out[i].value = spend.out[i].value;
        tx->out[i].script_len = spend.out[i].script.len;
        memcpy(tx->out[i].script, spend.out[i].script.data, spend.out[i].script.len);
    }
}

void test_mainnet_pins88(void) {
    size_t spend_len = tp_hex_decode(PINS88_SPEND_HEX, spend_raw, sizeof spend_raw);
    size_t funding_len = tp_hex_decode(PINS88_FUNDING_HEX, funding_raw, sizeof funding_raw);
    uint8_t pool[PQSB_N][PQSB_COMMIT_LEN];
    uint8_t lengths[PQSB_H];
    uint8_t spk[34];
    uint8_t z[PQSB_H + 1][32];
    pqsb_script script;
    pqsb_tx tx;
    tp_slice wscript;
    const tp_slice *w;
    secp256k1_context *ctx;
    unsigned i;
    unsigned l;
    unsigned checks = 0;

    CHECK(spend_len > 0 && tp_parse(spend_raw, spend_len, &spend));
    CHECK(funding_len > 0 && tp_parse(funding_raw, funding_len, &funding));
    CHECK(spend.n_in == 1 && spend.in[0].n_wit == N_WIT);
    if (spend.in[0].n_wit != N_WIT) {
        return;
    }
    w = spend.in[0].wit;
    wscript = w[N_WIT - 1];
    CHECK(wscript.len == PQSB_SCRIPT_LEN);

    /* Commitments are pushed C_79 first; pool[0] = C_1. */
    for (i = 0; i < PQSB_N; i++) {
        const uint8_t *p = wscript.data + i * (1 + PQSB_COMMIT_LEN);
        CHECK(p[0] == PQSB_COMMIT_LEN);
        memcpy(pool[PQSB_N - 1 - i], p + 1, PQSB_COMMIT_LEN);
    }
    lengths[0] = 55;
    for (l = 1; l < PQSB_H; l++) {
        lengths[l] = PQSB_D_REST;
    }

    /* 1. The builder reproduces the mainnet script byte for byte. */
    CHECK(pqsb_script_build(pool, lengths, wscript.data + wscript.len - 1 - PQSB_PUBKEY_LEN, &script) == 0);
    CHECK(script.len == wscript.len && memcmp(script.bytes, wscript.data, wscript.len) == 0);
    CHECK(script.ops == PQSB_SCRIPT_OPS);

    /* 2. Its P2WSH hash is the funded output. */
    CHECK(pqsb_script_pubkey(&script, spk) == 0);
    CHECK(funding.out[VOUT_FUNDING].script.len == 34 && memcmp(spk, funding.out[VOUT_FUNDING].script.data, 34) == 0);

    /* 3. The ten BIP143 context digests satisfy all 37 ECDSA checks. */
    load_tx_template(&tx);
    for (i = 0; i <= PQSB_H; i++) {
        CHECK(pqsb_tx_context_digest(&tx, &script, i, z[i]) == 0);
    }
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    {
        tp_slice ord_key;
        ord_key.data = wscript.data + wscript.len - 1 - PQSB_PUBKEY_LEN;
        ord_key.len = PQSB_PUBKEY_LEN;
        CHECK(verify_sig(ctx, w[0], ord_key, z[PQSB_H]));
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
            CHECK(pqsb_ripemd160(w[base - 1].data, w[base - 1].len, h) == 0 && in_pool(pool, h));
        }
        t = w[base];
        a = w[base + 1];
        s = w[base + 2];
        b = w[base + 3];
        CHECK(t.len == lengths[l - 1]);
        CHECK(s.len == PQSB_OPENING_LEN && s.data[0] == 0x30 && s.data[1] == 0x39);
        CHECK(pqsb_hash160(s.data, s.len, h) == 0 && in_pool(pool, h));
        CHECK(verify_sig(ctx, s, a, z[l - 1]));
        CHECK(verify_sig(ctx, t, b, z[l - 1]));
        CHECK(verify_sig(ctx, s, b, z[l]));
        CHECK(verify_sig(ctx, t, a, z[l]));
        checks += 4;
    }
    CHECK(checks == 4 * PQSB_H + 1);
    printf("mainnet pins88: script %zu B / %u ops rebuilt, P2WSH matches funding, %u ECDSA checks\n",
           script.len, script.ops, checks);

    /* 4. One satoshi less breaks the ordinary signature. */
    {
        uint8_t z9[32];
        tp_slice ord_key;
        ord_key.data = wscript.data + wscript.len - 1 - PQSB_PUBKEY_LEN;
        ord_key.len = PQSB_PUBKEY_LEN;
        tx.out[0].value -= 1;
        CHECK(pqsb_tx_context_digest(&tx, &script, PQSB_H, z9) == 0);
        CHECK(!verify_sig(ctx, w[0], ord_key, z9));
    }
    secp256k1_context_destroy(ctx);
}
