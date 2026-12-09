/*
 * End-to-end at the regtest level 64 (SPEC.md 1): derive keys, search
 * nonces on the CPU, build the witness, serialize, then re-check the
 * parsed bytes with the same independent checker as the mainnet vector.
 */
#include <stdio.h>
#include <string.h>

#include <secp256k1.h>

#include "hash.h"
#include "keys.h"
#include "pqsb.h"
#include "search.h"
#include "spendcheck.h"
#include "test.h"
#include "tx.h"
#include "txparse.h"
#include "verify.h"

#define LEVEL 64u
#define MAX_TRIES (1u << 22)
#define PREV_VALUE 100000u

static pqsb_vault_keys keys;
static pqsb_search search;
static pqsb_spend spend;
static pqsb_item items[PQSB_WITNESS_ITEMS];
static uint8_t raw[8192];
static tp_tx parsed;
static spendcheck_result result;

static void make_template(pqsb_tx *tx) {
    static const uint8_t label[] = "pqsb-core test prevout";
    static const uint8_t zero_nonce[PQSB_NONCE_LEN];
    memset(tx, 0, sizeof *tx);
    tx->version = 2;
    (void)pqsb_sha256(label, sizeof label - 1, tx->prev_txid);
    tx->prev_vout = 0;
    tx->prev_value = PREV_VALUE;
    tx->sequence = 0xfffffffdu;
    tx->locktime = 0;
    tx->n_out = 2;
    tx->out[0].value = PREV_VALUE - 2000;
    tx->out[0].script_len = 22;
    tx->out[0].script[0] = 0x00;
    tx->out[0].script[1] = 0x14;
    memset(tx->out[0].script + 2, 0x11, 20);
    pqsb_tx_set_nonce_output(tx, 1, zero_nonce);
}

static void next_nonce(const uint8_t base[PQSB_NONCE_LEN], uint64_t counter, uint8_t out[PQSB_NONCE_LEN]) {
    unsigned i;
    memcpy(out, base, PQSB_NONCE_LEN);
    for (i = 0; i < 8; i++) {
        out[PQSB_NONCE_LEN - 1 - i] ^= (uint8_t)(counter >> (8 * i));
    }
}

static void test_plan_matches_reference(const pqsb_tx *tmpl) {
    static const uint8_t label[] = "plan nonce";
    uint8_t nonce[PQSB_NONCE_LEN];
    uint8_t hash_outputs[32];
    uint8_t want[32];
    uint8_t got[32];
    pqsb_tx tx = *tmpl;
    unsigned k;

    (void)pqsb_sha256(label, sizeof label - 1, nonce);
    pqsb_tx_set_nonce_output(&tx, tx.n_out - 1, nonce);
    CHECK(pqsb_tx_hash_outputs(&tx, want) == 0);
    CHECK(pqsb_plan_hash_outputs(&search.plan, nonce, hash_outputs) == 0);
    CHECK(memcmp(want, hash_outputs, 32) == 0);
    for (k = 0; k <= PQSB_H; k++) {
        CHECK(pqsb_tx_context_digest(&tx, &search.script, k, want) == 0);
        CHECK(pqsb_plan_digest(&search.plan, hash_outputs, k, got) == 0);
        CHECK(memcmp(want, got, 32) == 0);
    }
}

void test_search_level64(void) {
    static const uint8_t base_label[] = "pqsb-core test nonce base";
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    pqsb_candidate cand;
    pqsb_tx tmpl;
    uint8_t ikm[32];
    uint8_t base[PQSB_NONCE_LEN];
    uint8_t nonce[PQSB_NONCE_LEN];
    uint8_t lengths[PQSB_H];
    uint8_t spk_keys[34];
    uint8_t spk_parsed[34];
    uint8_t z9[32];
    size_t n_items;
    size_t raw_len = 0;
    uint64_t counter;
    int found = 0;
    unsigned i;

    for (i = 0; i < sizeof ikm; i++) {
        ikm[i] = (uint8_t)(0xa0 + i);
    }
    CHECK(ctx != NULL);
    CHECK(pqsb_keys_derive(ctx, ikm, LEVEL, &keys) == PQSB_OK);
    make_template(&tmpl);
    CHECK(pqsb_search_init(&search, &keys, &tmpl) == PQSB_OK);
    test_plan_matches_reference(&tmpl);

    (void)pqsb_sha256(base_label, sizeof base_label - 1, base);
    for (counter = 0; counter < MAX_TRIES && !found; counter++) {
        int rc;
        next_nonce(base, counter, nonce);
        rc = pqsb_search_try(&search, nonce, &cand);
        CHECK(rc >= 0);
        if (rc == 1 && pqsb_search_build_spend(ctx, &search, &cand, &spend) == PQSB_OK) {
            found = 1;
        }
    }
    printf("search level %u: %llu tries, pos1 %llu, all %llu, distinct %llu, tagged %llu, accepted %llu\n",
           LEVEL, (unsigned long long)search.stats.tries, (unsigned long long)search.stats.pos1,
           (unsigned long long)search.stats.all_positions, (unsigned long long)search.stats.distinct,
           (unsigned long long)search.stats.tagged, (unsigned long long)search.stats.accepted);
    CHECK(found);
    if (!found) {
        pqsb_search_free(&search);
        pqsb_keys_wipe(&keys);
        secp256k1_context_destroy(ctx);
        return;
    }

    n_items = pqsb_spend_items(&spend, items);
    CHECK(n_items == PQSB_WITNESS_ITEMS);
    for (i = 0; i < n_items; i++) {
        CHECK(items[i].len <= 80 || i == n_items - 1);
    }
    CHECK(pqsb_tx_serialize(&spend.tx, items, n_items, raw, sizeof raw, &raw_len) == PQSB_OK);
    CHECK(tp_parse(raw, raw_len, &parsed));
    CHECK(pqsb_level_lengths(LEVEL, lengths) == PQSB_OK);
    CHECK(spendcheck_run(&parsed, PREV_VALUE, lengths, &result) == 4 * PQSB_H + 1);

    /* The spend pays from the vault address derived from the keys. */
    CHECK(pqsb_script_pubkey(&search.script, spk_keys) == PQSB_OK);
    CHECK(pqsb_script_pubkey(&result.script, spk_parsed) == PQSB_OK);
    CHECK(memcmp(spk_keys, spk_parsed, 34) == 0);

    /* The interpreter accepts it; tampering with a number, a T or the payment fails. */
    CHECK(pqsb_verify_spend(ctx, &spend.tx, items, n_items, spk_keys) == PQSB_OK);
    {
        /* T of the last position is the first item above the tags. */
        const size_t last_t = 1 + PQSB_GROUPS;
        pqsb_item bad[PQSB_WITNESS_ITEMS];
        uint8_t other_number = 5;
        uint8_t t_copy[PQSB_D_REST];
        pqsb_tx tx = spend.tx;

        memcpy(bad, items, sizeof bad);
        if (items[n_items - 2].len == 1) {
            other_number = (uint8_t)(items[n_items - 2].data[0] + 1);
        }
        bad[n_items - 2].data = &other_number;
        bad[n_items - 2].len = 1;
        CHECK(pqsb_verify_spend(ctx, &spend.tx, bad, n_items, spk_keys) != PQSB_OK);

        memcpy(bad, items, sizeof bad);
        memcpy(t_copy, items[last_t].data, items[last_t].len);
        t_copy[items[last_t].len - 2] ^= 0x01;
        bad[last_t].data = t_copy;
        CHECK(pqsb_verify_spend(ctx, &spend.tx, bad, n_items, spk_keys) != PQSB_OK);

        tx.out[0].value -= 1;
        CHECK(pqsb_verify_spend(ctx, &tx, items, n_items, spk_keys) != PQSB_OK);
    }

    /* One satoshi less breaks the ordinary signature. */
    result.tx.out[0].value -= 1;
    CHECK(pqsb_tx_context_digest(&result.tx, &result.script, PQSB_H, z9) == 0);
    CHECK(!spendcheck_verify_sig(parsed.in[0].wit[0], result.ordinary_pubkey, PQSB_PUBKEY_LEN, z9));

    printf("search level %u: spend %zu bytes, %u witness items, %u ECDSA checks\n", LEVEL, raw_len,
           (unsigned)PQSB_WITNESS_ITEMS, 4u * PQSB_H + 1u);

    pqsb_search_free(&search);
    pqsb_keys_wipe(&keys);
    secp256k1_context_destroy(ctx);
}
