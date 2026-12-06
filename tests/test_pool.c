/*
 * Pool, pin and arrangement rules against the paper's published figures
 * (SPEC.md 6.2, 6.3): acceptance rates over random position matches, a
 * brute-force count as reference, and the exact length windows of T.
 */
#include <stdio.h>
#include <string.h>

#include <secp256k1.h>

#include "pool.h"
#include "pqsb.h"
#include "search.h"
#include "test.h"
#include "u256.h"

#define SAMPLES 200000u
#define BRUTE_SAMPLES 300u

static uint64_t rng_state = 0x9e3779b97f4a7c15u;

/* xorshift64*: fixed seed, so the test is deterministic. */
static uint32_t rng_next(void) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return (uint32_t)((rng_state * 0x2545f4914f6cdd1du) >> 32);
}

static uint8_t rng_entry(void) {
    uint32_t v;
    do {
        v = rng_next() & 0x7fu;
    } while (v >= PQSB_N);
    return (uint8_t)v;
}

static int distinct(const uint8_t e[PQSB_H]) {
    unsigned a, b;
    for (a = 0; a < PQSB_H; a++) {
        for (b = a + 1; b < PQSB_H; b++) {
            if (e[a] == e[b]) {
                return 0;
            }
        }
    }
    return 1;
}

/* Reference: plain list simulation of one forger tuple, written independently of pool.c. */
static int brute_tuple(const uint8_t t[PQSB_C], const uint8_t pin[PQSB_C]) {
    uint8_t list[PQSB_N];
    unsigned size = PQSB_N;
    unsigned i, k, pos;
    for (k = 0; k < PQSB_N; k++) {
        list[k] = (uint8_t)k;
    }
    for (i = 0; i < PQSB_C; i++) {
        int tagged = 0;
        for (pos = 0; pos < size && list[pos] != t[i]; pos++) {
        }
        if (pos == size) {
            return 0;
        }
        for (k = pos; k + 1 < size; k++) {
            list[k] = list[k + 1];
        }
        size--;
        pos += i;
        if (pos >= size) {
            return 0;
        }
        for (k = 0; k < PQSB_C; k++) {
            tagged |= pin[k] == list[pos];
        }
        if (!tagged) {
            return 0;
        }
        for (k = pos; k + 1 < size; k++) {
            list[k] = list[k + 1];
        }
        size--;
    }
    return 1;
}

static unsigned brute_count(const uint8_t e[PQSB_H], const uint8_t pin[PQSB_C]) {
    uint8_t t[PQSB_C];
    unsigned a, b, c, d;
    unsigned count = 0;
    for (a = 0; a < PQSB_H; a++) {
        for (b = 0; b < PQSB_H; b++) {
            for (c = 0; c < PQSB_H; c++) {
                for (d = 0; d < PQSB_H; d++) {
                    if (a == b || a == c || a == d || b == c || b == d || c == d) {
                        continue;
                    }
                    t[0] = e[a];
                    t[1] = e[b];
                    t[2] = e[c];
                    t[3] = e[d];
                    count += (unsigned)brute_tuple(t, pin);
                }
            }
        }
    }
    return count;
}

void test_pool_rules(void) {
    uint8_t e[PQSB_H];
    uint8_t depth[PQSB_H];
    uint8_t pin[PQSB_C];
    unsigned n_distinct = 0;
    unsigned n_feasible = 0;
    unsigned n_single = 0;
    unsigned n_brute = 0;
    unsigned i, l;
    double r_distinct, r_feasible, r_single;

    for (i = 0; i < SAMPLES; i++) {
        unsigned x;
        for (l = 0; l < PQSB_H; l++) {
            e[l] = rng_entry();
        }
        if (!distinct(e)) {
            continue;
        }
        n_distinct++;
        if (!pqsb_pool_honest(e, depth, pin)) {
            continue;
        }
        n_feasible++;
        x = pqsb_pool_pinned_tuples(e, pin);
        /* The honest tuple always counts. */
        CHECK(x >= 1);
        if (n_brute < BRUTE_SAMPLES) {
            CHECK(x == brute_count(e, pin));
            n_brute++;
        }
        n_single += x == 1;
    }

    r_distinct = (double)n_distinct / SAMPLES;
    r_feasible = (double)n_feasible / n_distinct;
    r_single = (double)n_single / n_feasible;
    printf("pool rules: distinct %.4f (exact 0.6233), feasible %.4f (paper W: 0.6080), "
           "120 arrangements %.4f (paper f ~ 0.95)\n",
           r_distinct, r_feasible, r_single);

    /* Exact values: prod(1 - i/79) and W / (79 P 9). Bounds are > 5 sigma wide. */
    CHECK(r_distinct > 0.6170 && r_distinct < 0.6295);
    CHECK(r_feasible > 0.6000 && r_feasible < 0.6160);
    /* The paper only sampled f: 0.95 (0.952 in its docs). */
    CHECK(r_single > 0.940 && r_single < 0.962);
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
