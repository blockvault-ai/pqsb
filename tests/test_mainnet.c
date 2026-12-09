/*
 * Mainnet vector: the public 88-bit spend of the earlier PQSB-segwit lock,
 * the one with pins. That lock is no longer built here. Its mined spend
 * stays as a check of the interpreter, the BIP143 digests and the
 * serializer against a transaction Bitcoin accepted.
 */
#include <string.h>

#include <secp256k1.h>

#include "spendcheck.h"
#include "test.h"
#include "tx.h"
#include "txparse.h"
#include "vectors.h"
#include "verify.h"

#define VOUT_FUNDING 11u
#define ITEMS_MAX 64u
/* Witness of the earlier lock, bottom first: the signature, then its last position as T, A, opening, B, index. */
#define LAST_POSITION_A 2u
#define LAST_POSITION_B 4u

static uint8_t spend_raw[8192];
static uint8_t funding_raw[2048];
static uint8_t again[8192];
static tp_tx spend;
static tp_tx funding;
static pqsb_tx tx;

/* Our serializer and txid reproduce the mined transaction exactly. */
static void test_serializer(const pqsb_item *items, size_t n, size_t spend_len) {
    static const char txid_hex[] = "fa160ab0659890d7d6945f63fd84448b074f1592d476b4fed931254778cd57b4";
    uint8_t want[32];
    uint8_t got[32];
    size_t again_len = 0;
    size_t i;

    CHECK(pqsb_tx_serialize(&tx, items, n, again, sizeof again, &again_len) == 0);
    CHECK(again_len == spend_len && memcmp(again, spend_raw, spend_len) == 0);
    CHECK(tp_hex_decode(txid_hex, want, sizeof want) == 32);
    CHECK(pqsb_tx_txid(&tx, got) == 0);
    for (i = 0; i < 32; i++) {
        CHECK(got[i] == want[31 - i]);
    }
}

void test_mainnet_pins88(void) {
    size_t spend_len = tp_hex_decode(PINS88_SPEND_HEX, spend_raw, sizeof spend_raw);
    size_t funding_len = tp_hex_decode(PINS88_FUNDING_HEX, funding_raw, sizeof funding_raw);
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    pqsb_item items[ITEMS_MAX];
    pqsb_item bad[ITEMS_MAX];
    const uint8_t *spk;
    size_t n;
    size_t i;
    int loaded;

    loaded = ctx != NULL && spend_len > 0 && tp_parse(spend_raw, spend_len, &spend) && funding_len > 0 &&
             tp_parse(funding_raw, funding_len, &funding) && spend.n_in == 1 &&
             spend.in[0].n_wit <= ITEMS_MAX && spend.in[0].n_wit > LAST_POSITION_B &&
             funding.n_out > VOUT_FUNDING && funding.out[VOUT_FUNDING].script.len == 34;
    CHECK(loaded);
    if (!loaded) {
        return;
    }
    spk = funding.out[VOUT_FUNDING].script.data;
    n = spend.in[0].n_wit;
    for (i = 0; i < n; i++) {
        items[i].data = spend.in[0].wit[i].data;
        items[i].len = spend.in[0].wit[i].len;
    }
    spendcheck_load_tx(&spend, funding.out[VOUT_FUNDING].value, &tx);

    /* Our interpreter accepts the consensus-valid spend, with the value read from the funding transaction. */
    CHECK(pqsb_verify_spend(ctx, &tx, items, n, spk) == 0);

    /* One satoshi less paid, or one less funded, breaks every signature. */
    tx.out[0].value -= 1;
    CHECK(pqsb_verify_spend(ctx, &tx, items, n, spk) != 0);
    tx.out[0].value += 1;
    tx.prev_value -= 1;
    CHECK(pqsb_verify_spend(ctx, &tx, items, n, spk) != 0);
    tx.prev_value += 1;

    /* A and B exchanged at a position. */
    memcpy(bad, items, n * sizeof *items);
    bad[LAST_POSITION_A] = items[LAST_POSITION_B];
    bad[LAST_POSITION_B] = items[LAST_POSITION_A];
    CHECK(pqsb_verify_spend(ctx, &tx, bad, n, spk) != 0);

    test_serializer(items, n, spend_len);
    printf("mainnet pins88 (earlier lock): mined spend accepted by the interpreter, serializer and txid reproduced\n");
    secp256k1_context_destroy(ctx);
}
