/*
 * Mainnet vector: the public 88-bit PQSB-segwit spend (SPEC.md 10).
 * Uses chain data only. Checks that our script builder, BIP143 digests and
 * the ECDSA relations of SPEC.md 5.2 reproduce a spend accepted by Bitcoin.
 */
#include <stdio.h>
#include <string.h>

#include <secp256k1.h>

#include "hash.h"
#include "pool.h"
#include "script.h"
#include "spendcheck.h"
#include "test.h"
#include "tx.h"
#include "txparse.h"
#include "vectors.h"
#include "verify.h"

#define VOUT_FUNDING 11u

static uint8_t spend_raw[8192];
static uint8_t funding_raw[2048];
static tp_tx spend;
static tp_tx funding;
static spendcheck_result result;

/* Witness index of T for position l = 1..9 (SPEC.md 4.3). A, S, B, j follow; a tag precedes. */
static size_t position_base(unsigned l) {
    if (l > PQSB_C) {
        return 1 + 5 * (size_t)(PQSB_H - l);
    }
    return 1 + 5 * (size_t)(PQSB_H - PQSB_C) + 6 * (size_t)(PQSB_C - l) + 1;
}

static int pool_index(const uint8_t h[PQSB_COMMIT_LEN]) {
    int i;
    for (i = 0; i < PQSB_N; i++) {
        if (memcmp(result.pool[i], h, PQSB_COMMIT_LEN) == 0) {
            return i;
        }
    }
    return -1;
}

/*
 * The spend was produced by an independent implementation. Its opened and
 * tagged commitments must be exactly what our pool rule derives, and our
 * count must give the 120 arrangements the paper requires for a release.
 */
static void test_released_arrangement(void) {
    const tp_slice *w = spend.in[0].wit;
    uint8_t entry[PQSB_H];
    uint8_t depth[PQSB_H];
    uint8_t pin[PQSB_C];
    uint8_t h[PQSB_COMMIT_LEN];
    unsigned l;

    for (l = 1; l <= PQSB_H; l++) {
        size_t base = position_base(l);
        int idx;
        CHECK(pqsb_hash160(w[base + 2].data, w[base + 2].len, h) == 0);
        idx = pool_index(h);
        CHECK(idx >= 0);
        entry[l - 1] = (uint8_t)idx;
    }
    CHECK(pqsb_pool_honest(entry, depth, pin) == 1);

    for (l = 1; l <= PQSB_H; l++) {
        tp_slice j = w[position_base(l) + 4];
        uint8_t released = 0;
        CHECK(j.len <= 1);
        if (j.len == 1) {
            released = j.data[0];
        }
        CHECK(depth[l - 1] == released);
    }
    for (l = 1; l <= PQSB_C; l++) {
        tp_slice tag = w[position_base(l) - 1];
        CHECK(pqsb_ripemd160(tag.data, tag.len, h) == 0);
        CHECK(pool_index(h) == (int)pin[l - 1]);
    }
    CHECK(pqsb_pool_pinned_tuples(entry, pin) * PQSB_MU == PQSB_MU);
    printf("mainnet pins88: depths and pins reproduced, %u arrangements\n",
           pqsb_pool_pinned_tuples(entry, pin) * PQSB_MU);
}

/* SPEC.md 10 test 5: every mutation of the witness must be rejected. */
static void test_mutations(const secp256k1_context *ctx, const pqsb_item *items, size_t n) {
    const uint8_t *spk = funding.out[VOUT_FUNDING].script.data;
    pqsb_item bad[64];
    uint8_t moved;
    uint8_t padded[PQSB_D_REST + 1];
    size_t base;

    /* Two tags swapped. */
    memcpy(bad, items, n * sizeof *items);
    bad[position_base(1) - 1] = items[position_base(2) - 1];
    bad[position_base(2) - 1] = items[position_base(1) - 1];
    CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) != 0);

    /* An index moved by one. */
    memcpy(bad, items, n * sizeof *items);
    base = position_base(9);
    moved = 1;
    if (items[base + 4].len == 1) {
        moved = (uint8_t)(items[base + 4].data[0] + 1);
    }
    bad[base + 4].data = &moved;
    bad[base + 4].len = 1;
    CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) != 0);

    /* A and B exchanged. */
    memcpy(bad, items, n * sizeof *items);
    base = position_base(5);
    bad[base + 1] = items[base + 3];
    bad[base + 3] = items[base + 1];
    CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) != 0);

    /* T padded by one byte: same (r, t), non-minimal DER, 60 bytes. */
    memcpy(bad, items, n * sizeof *items);
    base = position_base(9);
    CHECK(items[base].len == PQSB_D_REST);
    if (items[base].len == PQSB_D_REST) {
        const uint8_t *t = items[base].data;
        memcpy(padded, t, 27);
        padded[1] = (uint8_t)(t[1] + 1);
        padded[26] = (uint8_t)(t[26] + 1);
        padded[27] = 0x00;
        memcpy(padded + 28, t + 27, PQSB_D_REST - 27);
        bad[base].data = padded;
        bad[base].len = sizeof padded;
        CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) != 0);
    }

    /* The untouched witness still passes. */
    memcpy(bad, items, n * sizeof *items);
    CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) == 0);
}

void test_mainnet_pins88(void) {
    size_t spend_len = tp_hex_decode(PINS88_SPEND_HEX, spend_raw, sizeof spend_raw);
    size_t funding_len = tp_hex_decode(PINS88_FUNDING_HEX, funding_raw, sizeof funding_raw);
    uint8_t lengths[PQSB_H];
    uint8_t spk[34];
    uint8_t z9[32];
    unsigned checks;

    CHECK(spend_len > 0 && tp_parse(spend_raw, spend_len, &spend));
    CHECK(funding_len > 0 && tp_parse(funding_raw, funding_len, &funding));
    CHECK(pqsb_level_lengths(88, lengths) == 0);

    /* 1 + 3. Script rebuilt byte for byte; BIP143 digests satisfy all 37 ECDSA checks. */
    checks = spendcheck_run(&spend, funding.out[VOUT_FUNDING].value, lengths, &result);
    CHECK(checks == 4 * PQSB_H + 1);

    /* 2. Its P2WSH hash is the funded output. */
    CHECK(pqsb_script_pubkey(&result.script, spk) == 0);
    CHECK(funding.out[VOUT_FUNDING].script.len == 34 && memcmp(spk, funding.out[VOUT_FUNDING].script.data, 34) == 0);
    printf("mainnet pins88: script %zu B / %u ops rebuilt, P2WSH matches funding, %u ECDSA checks\n",
           result.script.len, result.script.ops, checks);

    /* 5. Our interpreter accepts the consensus-valid spend. */
    {
        pqsb_item items[64];
        size_t i;
        secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        for (i = 0; i < spend.in[0].n_wit; i++) {
            items[i].data = spend.in[0].wit[i].data;
            items[i].len = spend.in[0].wit[i].len;
        }
        CHECK(pqsb_verify_spend(ctx, &result.tx, items, spend.in[0].n_wit,
                                funding.out[VOUT_FUNDING].script.data) == 0);
        result.tx.out[0].value -= 1;
        CHECK(pqsb_verify_spend(ctx, &result.tx, items, spend.in[0].n_wit,
                                funding.out[VOUT_FUNDING].script.data) != 0);
        result.tx.out[0].value += 1;
        test_mutations(ctx, items, spend.in[0].n_wit);
        secp256k1_context_destroy(ctx);

        /* 7. Our serializer and txid reproduce the mined transaction exactly. */
        {
            static uint8_t again[8192];
            static const char txid_hex[] = "fa160ab0659890d7d6945f63fd84448b074f1592d476b4fed931254778cd57b4";
            uint8_t want[32];
            uint8_t got[32];
            size_t again_len = 0;
            CHECK(pqsb_tx_serialize(&result.tx, items, spend.in[0].n_wit, again, sizeof again, &again_len) == 0);
            CHECK(again_len == spend_len && memcmp(again, spend_raw, spend_len) == 0);
            CHECK(tp_hex_decode(txid_hex, want, sizeof want) == 32);
            CHECK(pqsb_tx_txid(&result.tx, got) == 0);
            for (i = 0; i < 32; i++) {
                CHECK(got[i] == want[31 - i]);
            }
        }
    }

    /* 6. Our pool and pin rules reproduce the released selection: 120 arrangements. */
    test_released_arrangement();

    /* 4. One satoshi less breaks the ordinary signature. */
    result.tx.out[0].value -= 1;
    CHECK(pqsb_tx_context_digest(&result.tx, &result.script, PQSB_H, z9) == 0);
    CHECK(!spendcheck_verify_sig(spend.in[0].wit[0], result.ordinary_pubkey, PQSB_PUBKEY_LEN, z9));
}
