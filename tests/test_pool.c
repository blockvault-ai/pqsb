/*
 * Layout, tag and arrangement rules (SPEC.md 4.2, 6.2, 6.3) against the
 * upstream Python's own results on 2,000 random draws, a brute-force count
 * over every order and aim as reference, and the exact length windows of T.
 */
#include <stdio.h>
#include <string.h>

#include <secp256k1.h>

#include "pool.h"
#include "pqsb.h"
#include "search.h"
#include "test.h"
#include "u256.h"

/* The vector counts arrangements up to this cap plus one. */
#define VECTOR_CAP 6u
#define BRUTE_DRAWS 3u

typedef struct {
    uint8_t entry[PQSB_H];
    uint8_t tag[PQSB_GROUPS];
    uint8_t number[PQSB_H];
    uint8_t left;
} draw;

static const draw DRAWS[] = {
#include "vectors/tags_pool.inc"
};

#define DRAW_COUNT (sizeof DRAWS / sizeof DRAWS[0])

/* The event table of pool.c against the schedule and joins it stands for, read as upstream's events() does. */
static void test_layout_table(void) {
    static const char schedule[] = "AllBlCllllf";
    static const char joins[] = "422";
    uint8_t stack_group[16];
    uint8_t stack_copy[16];
    unsigned depth = 0;
    unsigned position = 0;
    unsigned i;

    CHECK(sizeof schedule - 1 == PQSB_EVENT_COUNT && sizeof joins - 1 == PQSB_GROUPS);
    for (i = 0; i < PQSB_EVENT_COUNT; i++) {
        const pqsb_event *ev = &PQSB_EVENTS[i];
        char c = schedule[i];
        if (c >= 'A' && c <= 'C') {
            unsigned group = (unsigned)(c - 'A');
            unsigned size = 3;
            unsigned j;
            if (joins[group] == '2') {
                size = 2;
            }
            CHECK(PQSB_GROUP_SIZE[group] == size);
            for (j = 0; j < size; j++) {
                stack_group[depth] = (uint8_t)group;
                stack_copy[depth] = (uint8_t)j;
                depth++;
            }
            CHECK(ev->type == PQSB_EVENT_TAG && ev->group == group && ev->above == depth);
        } else if (c == 'l') {
            CHECK(depth > 0);
            depth--;
            CHECK(ev->type == PQSB_EVENT_LOOKUP && ev->group == stack_group[depth] &&
                  ev->copy == stack_copy[depth] && ev->above == depth && ev->position == position);
            CHECK(PQSB_GROUP_POSITION[stack_group[depth]][stack_copy[depth]] == position);
            position++;
        } else {
            CHECK(c == 'f' && ev->type == PQSB_EVENT_FREE && ev->above == depth && ev->position == position);
            position++;
        }
    }
    CHECK(depth == 0 && position == PQSB_H);
}

typedef struct {
    const uint8_t *entry;
    const uint8_t *tag;
    uint8_t order[PQSB_H];
    unsigned accepted;
} brute;

static const uint8_t AIMS[6][PQSB_GROUPS] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};

/* Every order of the openings from position `filled` on, each with every aim of the tags. */
static void brute_orders(brute *b, unsigned filled, unsigned used) {
    unsigned a;
    if (filled == PQSB_H) {
        unsigned aim;
        for (aim = 0; aim < 6; aim++) {
            uint8_t tag[PQSB_GROUPS];
            uint8_t number[PQSB_H];
            unsigned g;
            for (g = 0; g < PQSB_GROUPS; g++) {
                tag[g] = b->tag[AIMS[aim][g]];
            }
            b->accepted += (unsigned)pqsb_pool_run(b->order, tag, number);
        }
        return;
    }
    for (a = 0; a < PQSB_H; a++) {
        if ((used >> a) & 1u) {
            continue;
        }
        b->order[filled] = b->entry[a];
        brute_orders(b, filled + 1, used | (1u << a));
    }
}

static unsigned brute_count(const uint8_t entry[PQSB_H], const uint8_t tag[PQSB_GROUPS]) {
    brute b;
    b.entry = entry;
    b.tag = tag;
    b.accepted = 0;
    brute_orders(&b, 0, 0);
    return b.accepted;
}

static void test_upstream_draws(void) {
    unsigned histogram[VECTOR_CAP + 2] = {0};
    unsigned brute_done = 0;
    size_t i;

    for (i = 0; i < DRAW_COUNT; i++) {
        const draw *d = &DRAWS[i];
        uint8_t tag[PQSB_GROUPS];
        uint8_t number[PQSB_H];
        uint8_t again[PQSB_H];
        unsigned left;
        int solved = pqsb_pool_solve(d->entry, tag, number);

        CHECK(d->left <= VECTOR_CAP + 1);
        histogram[d->left]++;
        CHECK(solved == (d->left != 0));
        if (!solved || d->left == 0) {
            continue;
        }
        /* The same tags as the upstream signer picks, and the same witness numbers. */
        CHECK(memcmp(tag, d->tag, sizeof tag) == 0);
        CHECK(memcmp(number, d->number, sizeof number) == 0);
        CHECK(pqsb_pool_run(d->entry, tag, again) == 1 && memcmp(again, number, sizeof number) == 0);

        left = pqsb_pool_arrangements(d->entry, tag, VECTOR_CAP);
        CHECK(left == d->left);
        CHECK(pqsb_pool_arrangements(d->entry, tag, PQSB_CAP) == (left > PQSB_CAP ? PQSB_CAP + 1 : left));
        if (brute_done < BRUTE_DRAWS && left <= VECTOR_CAP) {
            CHECK(brute_count(d->entry, tag) == left);
            brute_done++;
        }
    }
    CHECK(brute_done == BRUTE_DRAWS);

    /* Upstream counts 32.7% of 60,000 draws with one arrangement; 2,000 draws are within 4 sigma of it. */
    printf("pool rules: %zu upstream draws reproduced; no tags %.3f, kept at cap %u %.3f (upstream 0.488, 0.327)\n",
           DRAW_COUNT, (double)histogram[0] / (double)DRAW_COUNT, (unsigned)PQSB_CAP,
           (double)histogram[1] / (double)DRAW_COUNT);
    CHECK(histogram[1] > DRAW_COUNT * 285 / 1000 && histogram[1] < DRAW_COUNT * 369 / 1000);
}

/* What the script refuses: a tag aimed elsewhere, an entry used twice, two openings exchanged in a group. */
static void test_refused_picks(void) {
    size_t i;
    for (i = 0; i < DRAW_COUNT; i++) {
        const draw *d = &DRAWS[i];
        uint8_t entry[PQSB_H];
        uint8_t tag[PQSB_GROUPS];
        uint8_t number[PQSB_H];
        if (d->left != 1) {
            continue;
        }
        CHECK(pqsb_pool_run(d->entry, d->tag, number) == 1);

        memcpy(tag, d->tag, sizeof tag);
        tag[0] = d->tag[1];
        tag[1] = d->tag[0];
        CHECK(pqsb_pool_run(d->entry, tag, number) == 0);

        /* The tag of a position's own opening: the position then finds its commitment gone. */
        memcpy(tag, d->tag, sizeof tag);
        tag[2] = d->entry[7];
        CHECK(pqsb_pool_run(d->entry, tag, number) == 0);

        memcpy(entry, d->entry, sizeof entry);
        entry[3] = d->entry[4];
        CHECK(pqsb_pool_run(entry, d->tag, number) == 0);

        /* One arrangement left: exchanging the two openings of group C is not one. */
        memcpy(entry, d->entry, sizeof entry);
        entry[3] = d->entry[4];
        entry[4] = d->entry[3];
        CHECK(pqsb_pool_run(entry, d->tag, number) == 0);
    }
}

void test_pool_rules(void) {
    test_layout_table();
    test_upstream_draws();
    test_refused_picks();
}

void test_length_windows(void) {
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    uint8_t lo[32];
    uint8_t hi[32];
    uint8_t one[32];
    uint8_t t[32];
    uint8_t sig[PQSB_D_REST + 1];
    uint8_t d;

    pqsb_u256_from_u32(one, 1);
    CHECK(pqsb_length_window(54, lo, hi) == PQSB_ERR_PARAM);
    CHECK(pqsb_length_window(60, lo, hi) == PQSB_ERR_PARAM);
    CHECK(pqsb_short_sig(one, 54, sig) == PQSB_ERR_PARAM);

    for (d = 55; d <= PQSB_D_REST; d++) {
        secp256k1_ecdsa_signature parsed;
        CHECK(pqsb_length_window(d, lo, hi) == PQSB_OK);

        /* Both ends encode to exactly D bytes of strict DER. */
        CHECK(pqsb_short_sig(lo, d, sig) == PQSB_OK);
        CHECK(sig[0] == 0x30 && sig[1] == d - 3 && sig[d - 1] == 0x01);
        CHECK(secp256k1_ecdsa_signature_parse_der(ctx, &parsed, sig, (size_t)d - 1));
        CHECK(pqsb_short_sig(hi, d, sig) == PQSB_OK);
        CHECK(secp256k1_ecdsa_signature_parse_der(ctx, &parsed, sig, (size_t)d - 1));

        /* One below or one above needs a different length. */
        (void)pqsb_u256_sub(t, lo, one);
        CHECK(pqsb_short_sig(t, d, sig) != PQSB_OK);
        (void)pqsb_u256_add(t, hi, one);
        CHECK(pqsb_short_sig(t, d, sig) != PQSB_OK);

        /* Adjacent levels tile: hi(D - 1) + 1 == lo(D). */
        if (d > 55) {
            uint8_t lo_prev[32];
            uint8_t hi_prev[32];
            CHECK(pqsb_length_window((uint8_t)(d - 1), lo_prev, hi_prev) == PQSB_OK);
            (void)pqsb_u256_add(t, hi_prev, one);
            CHECK(pqsb_u256_cmp(t, lo) == 0);
        }
    }
    secp256k1_context_destroy(ctx);
}
