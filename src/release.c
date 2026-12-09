#include "release.h"

#include <string.h>

#include "hash.h"
#include "pool.h"
#include "pqsb.h"
#include "script.h"
#include "verify.h"

#define COMMIT_PUSH_LEN (1 + PQSB_COMMIT_LEN)

/* Witness index of T for position l = 1..H (SPEC.md 4.3): A, Sigma, B and the number follow. */
static size_t position_base(unsigned l) {
    return 1 + PQSB_GROUPS + 5 * (size_t)(PQSB_H - l);
}

/* Pool index (0 = C_1) of a commitment in the witness script, which pushes C_113 first. */
static int pool_index(const uint8_t *script, const uint8_t h[PQSB_COMMIT_LEN]) {
    int i;
    for (i = 0; i < PQSB_N; i++) {
        const uint8_t *p = script + (size_t)i * COMMIT_PUSH_LEN;
        if (p[0] == PQSB_COMMIT_LEN && memcmp(p + 1, h, PQSB_COMMIT_LEN) == 0) {
            return PQSB_N - 1 - i;
        }
    }
    return -1;
}

/*
 * SPEC.md 6.5 step 3: read the opened and tagged commitments back from the
 * witness, re-run the script's picks on them, and require the released
 * numbers and no more arrangements than the cap.
 */
static int arrangements_ok(const pqsb_item *items, size_t n) {
    const pqsb_item *script = &items[n - 1];
    uint8_t entry[PQSB_H];
    uint8_t number[PQSB_H];
    uint8_t tag[PQSB_GROUPS];
    uint8_t h[PQSB_COMMIT_LEN];
    unsigned l;

    if (script->len != PQSB_SCRIPT_LEN) {
        return 0;
    }
    for (l = 0; l < PQSB_GROUPS; l++) {
        const pqsb_item *preimage = &items[1 + l];
        int idx;
        if (preimage->len != PQSB_TAG_LEN ||
            pqsb_ripemd160(preimage->data, preimage->len, h) != PQSB_OK) {
            return 0;
        }
        idx = pool_index(script->data, h);
        if (idx < 0) {
            return 0;
        }
        tag[l] = (uint8_t)idx;
    }
    for (l = 1; l <= PQSB_H; l++) {
        const pqsb_item *sigma = &items[position_base(l) + 2];
        int idx;
        if (sigma->len != PQSB_OPENING_LEN || pqsb_hash160(sigma->data, sigma->len, h) != PQSB_OK) {
            return 0;
        }
        idx = pool_index(script->data, h);
        if (idx < 0) {
            return 0;
        }
        entry[l - 1] = (uint8_t)idx;
    }
    if (!pqsb_pool_run(entry, tag, number)) {
        return 0;
    }
    for (l = 1; l <= PQSB_H; l++) {
        const pqsb_item *j = &items[position_base(l) + 4];
        uint8_t released = 0;
        if (j->len > 1 || (j->len == 1 && j->data[0] == 0)) {
            return 0;
        }
        if (j->len == 1) {
            released = j->data[0];
        }
        if (released != number[l - 1]) {
            return 0;
        }
    }
    return pqsb_pool_arrangements(entry, tag, PQSB_CAP) <= PQSB_CAP;
}

int pqsb_release_check(const secp256k1_context *ctx, const pqsb_spend *sp,
                       const uint8_t script_pubkey[34]) {
    pqsb_item items[PQSB_WITNESS_ITEMS];
    pqsb_tx lowered;
    size_t n = pqsb_spend_items(sp, items);

    if (n != PQSB_WITNESS_ITEMS || !pqsb_tx_ends_with_nonce(&sp->tx) || sp->tx.n_out < 2 ||
        sp->tx.out[0].value == 0) {
        return PQSB_ERR_VERIFY;
    }
    if (pqsb_verify_spend(ctx, &sp->tx, items, n, script_pubkey) != PQSB_OK) {
        return PQSB_ERR_VERIFY;
    }

    /* The signatures must bind the outputs: one satoshi less has to fail. */
    lowered = sp->tx;
    lowered.out[0].value -= 1;
    if (pqsb_verify_spend(ctx, &lowered, items, n, script_pubkey) == PQSB_OK) {
        return PQSB_ERR_VERIFY;
    }

    if (!arrangements_ok(items, n)) {
        return PQSB_ERR_VERIFY;
    }
    return PQSB_OK;
}

int pqsb_release_weight_bound(const pqsb_tx *tx, unsigned level, uint32_t *weight) {
    /* Static: about 4.5 KB, kept off the WASM stack. Holds sizes only, never secrets. */
    static pqsb_spend shape;
    pqsb_item items[PQSB_WITNESS_ITEMS];
    uint8_t lengths[PQSB_H];
    unsigned l;
    size_t n;

    if (pqsb_level_lengths(level, lengths) != PQSB_OK || !pqsb_tx_ends_with_nonce(tx)) {
        return PQSB_ERR_PARAM;
    }
    memset(&shape, 0, sizeof shape);
    shape.tx = *tx;
    shape.sig_ord_len = PQSB_SIG_ORD_MAX;
    for (l = 0; l < PQSB_H; l++) {
        shape.t_len[l] = lengths[l];
        /* Any number but 0 is one byte. */
        shape.number[l] = 1;
    }
    n = pqsb_spend_items(&shape, items);
    return pqsb_tx_weight(tx, items, n, weight);
}
