/*
 * Upstream vector: a spend of the lock with tags over groups that Espresso
 * Systems' Python found, signed and serialized (tests/vectors/tags_spend.hex,
 * made by tools/tags_vectors.py). It is level 80's layout at test lengths,
 * 59 bytes at every position, and shares no code with this core.
 *
 * Our script builder, BIP143 digests, interpreter, pool rules and serializer
 * have to agree with it byte for byte.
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

/* The vector spends an output of this value (tools/tags_vectors.py). */
#define AMOUNT 100000u
#define ITEMS_MAX 64u

static uint8_t spend_raw[8192];
static uint8_t again[8192];
static tp_tx spend;
static spendcheck_result result;

/* Witness index of T for position l = 1..H (SPEC.md 4.3): A, opening, B and the number follow. */
static size_t position_base(unsigned l) {
    return 1 + PQSB_GROUPS + 5 * (size_t)(PQSB_H - l);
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

static uint8_t number_of(tp_slice item) {
    if (item.len == 1) {
        return item.data[0];
    }
    return 0;
}

/*
 * The tags and numbers the upstream signer released are exactly what our
 * rules give for its openings, and the spend leaves one arrangement.
 */
static void test_released_picks(void) {
    const tp_slice *w = spend.in[0].wit;
    uint8_t entry[PQSB_H];
    uint8_t tag[PQSB_GROUPS];
    uint8_t number[PQSB_H];
    uint8_t solved_tag[PQSB_GROUPS];
    uint8_t solved_number[PQSB_H];
    uint8_t h[PQSB_COMMIT_LEN];
    unsigned g;
    unsigned l;

    for (g = 0; g < PQSB_GROUPS; g++) {
        int idx;
        CHECK(pqsb_ripemd160(w[1 + g].data, w[1 + g].len, h) == 0);
        idx = pool_index(h);
        CHECK(idx >= 0);
        tag[g] = (uint8_t)idx;
    }
    for (l = 1; l <= PQSB_H; l++) {
        size_t base = position_base(l);
        int idx;
        CHECK(pqsb_hash160(w[base + 2].data, w[base + 2].len, h) == 0);
        idx = pool_index(h);
        CHECK(idx >= 0);
        entry[l - 1] = (uint8_t)idx;
    }

    CHECK(pqsb_pool_run(entry, tag, number) == 1);
    for (l = 1; l <= PQSB_H; l++) {
        tp_slice released = w[position_base(l) + 4];
        CHECK(released.len <= 1);
        CHECK(number[l - 1] == number_of(released));
    }
    CHECK(pqsb_pool_solve(entry, solved_tag, solved_number) == 1);
    CHECK(memcmp(solved_tag, tag, sizeof tag) == 0);
    CHECK(memcmp(solved_number, number, sizeof number) == 0);
    CHECK(pqsb_pool_arrangements(entry, tag, PQSB_CAP) == 1);
    printf("upstream tags spend: tags and numbers reproduced, %u arrangement left\n",
           pqsb_pool_arrangements(entry, tag, PQSB_CAP));
}

/* SPEC.md 10: every change to the witness must be refused. */
static void test_mutations(const secp256k1_context *ctx, const pqsb_item *items, size_t n,
                           const uint8_t spk[34]) {
    pqsb_item bad[ITEMS_MAX];
    uint8_t own_tag[PQSB_TAG_LEN];
    uint8_t padded[PQSB_D_REST + 1];
    uint8_t moved;
    size_t base;
    unsigned l;

    /* Two groups' tags exchanged. */
    memcpy(bad, items, n * sizeof *items);
    bad[1] = items[2];
    bad[2] = items[1];
    CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) != 0);

    /* A group met with the tag of a position's own opening, which the spend also reveals. */
    memcpy(bad, items, n * sizeof *items);
    base = position_base(1);
    CHECK(pqsb_sha256(items[base + 2].data, items[base + 2].len, own_tag) == 0);
    bad[PQSB_GROUPS].data = own_tag;
    bad[PQSB_GROUPS].len = sizeof own_tag;
    CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) != 0);

    /* The number of any one position moved by one. */
    for (l = 1; l <= PQSB_H; l++) {
        memcpy(bad, items, n * sizeof *items);
        base = position_base(l);
        moved = 1;
        if (items[base + 4].len == 1) {
            moved = (uint8_t)(items[base + 4].data[0] + 1);
        }
        bad[base + 4].data = &moved;
        bad[base + 4].len = 1;
        CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) != 0);
    }

    /* A and B exchanged. */
    memcpy(bad, items, n * sizeof *items);
    base = position_base(5);
    bad[base + 1] = items[base + 3];
    bad[base + 3] = items[base + 1];
    CHECK(pqsb_verify_spend(ctx, &result.tx, bad, n, spk) != 0);

    /* T padded by one byte: same (r, t), non-minimal DER, 60 bytes. */
    memcpy(bad, items, n * sizeof *items);
    base = position_base(8);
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

void test_upstream_tags(void) {
    size_t spend_len = tp_hex_decode(TAGS_SPEND_HEX, spend_raw, sizeof spend_raw);
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    pqsb_item items[ITEMS_MAX];
    uint8_t lengths[PQSB_H];
    uint8_t spk[34];
    size_t again_len = 0;
    size_t n;
    size_t i;
    unsigned checks;
    int loaded;

    loaded = ctx != NULL && spend_len > 0 && tp_parse(spend_raw, spend_len, &spend) && spend.n_in == 1 &&
             spend.in[0].n_wit <= ITEMS_MAX;
    CHECK(loaded);
    if (!loaded) {
        return;
    }
    memset(lengths, PQSB_D_REST, sizeof lengths);

    /* Script rebuilt byte for byte from its commitments; BIP143 digests satisfy all 33 ECDSA checks. */
    checks = spendcheck_run(&spend, AMOUNT, lengths, &result);
    CHECK(checks == 4 * PQSB_H + 1);
    CHECK(pqsb_script_pubkey(&result.script, spk) == 0);
    printf("upstream tags spend: script %zu B / %u ops rebuilt byte for byte, %u ECDSA checks\n",
           result.script.len, result.script.ops, checks);

    n = spend.in[0].n_wit;
    for (i = 0; i < n; i++) {
        items[i].data = spend.in[0].wit[i].data;
        items[i].len = spend.in[0].wit[i].len;
    }

    /* Our interpreter accepts it, and refuses it with one satoshi less paid. */
    CHECK(pqsb_verify_spend(ctx, &result.tx, items, n, spk) == 0);
    result.tx.out[0].value -= 1;
    CHECK(pqsb_verify_spend(ctx, &result.tx, items, n, spk) != 0);
    result.tx.out[0].value += 1;
    if (checks == 4 * PQSB_H + 1) {
        test_mutations(ctx, items, n, spk);
        test_released_picks();
    }

    /* Our serializer reproduces the upstream bytes. */
    CHECK(pqsb_tx_serialize(&result.tx, items, n, again, sizeof again, &again_len) == 0);
    CHECK(again_len == spend_len && memcmp(again, spend_raw, spend_len) == 0);
    secp256k1_context_destroy(ctx);
}
