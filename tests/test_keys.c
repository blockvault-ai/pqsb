/*
 * SPEC.md 3 key derivation. The known-answer values come from the
 * independent Python reference tools/keys_ref.py (big ints + hmac).
 */
#include <string.h>

#include <secp256k1.h>

#include "hash.h"
#include "keys.h"
#include "pqsb.h"
#include "script.h"
#include "test.h"
#include "txparse.h"

static pqsb_vault_keys keys_a;
static pqsb_vault_keys keys_b;

static int equals_hex(const uint8_t *got, size_t len, const char *hex) {
    uint8_t want[64];
    if (len > sizeof want || tp_hex_decode(hex, want, sizeof want) != len) {
        return 0;
    }
    return memcmp(got, want, len) == 0;
}

static void test_known_answer(const secp256k1_context *ctx) {
    uint8_t ikm[32];
    uint8_t digest[32];
    size_t i;

    for (i = 0; i < sizeof ikm; i++) {
        ikm[i] = (uint8_t)i;
    }
    CHECK(pqsb_keys_derive(ctx, ikm, 80, &keys_a) == PQSB_OK);
    CHECK(keys_a.level == 80);
    CHECK(equals_hex(keys_a.k_ord, 32, "6e3118bb50eccdfb788e2a9bf10fd63c6aad89c9a433f025ade3707c6e080768"));
    CHECK(equals_hex(keys_a.s[0], 32, "2ce04f7d46c7c452eee89f1ea62962ef6e2725c176228ee6525b75b4f30c8f33"));
    CHECK(equals_hex(keys_a.s[PQSB_N - 1], 32,
                     "51fa2b8ab7cdd41b9970a1934fd15f6c8e01baec38f3e60df3fd9c3753eec691"));

    CHECK(pqsb_sha256(&keys_a.s[0][0], sizeof keys_a.s, digest) == PQSB_OK);
    CHECK(equals_hex(digest, 32, "1930352e6504649699063783acf8e73c5055c095f36928f23969a3a8a45b3d14"));
    CHECK(pqsb_sha256(&keys_a.opening[0][0], sizeof keys_a.opening, digest) == PQSB_OK);
    CHECK(equals_hex(digest, 32, "1c874ecf3ab22965c6e25a0c64520d49c99ef55efc8dc611530ba11b36497425"));
}

static void test_public_parts(void) {
    uint8_t c[PQSB_COMMIT_LEN];
    size_t j;
    for (j = 0; j < PQSB_N; j++) {
        CHECK(keys_a.opening[j][0] == 0x30 && keys_a.opening[j][1] == 0x39);
        CHECK(keys_a.opening[j][PQSB_OPENING_LEN - 1] == 0x01);
        CHECK(pqsb_hash160(keys_a.opening[j], PQSB_OPENING_LEN, c) == PQSB_OK);
        CHECK(memcmp(c, keys_a.commitment[j], PQSB_COMMIT_LEN) == 0);
        CHECK(pqsb_ripemd160(keys_a.tag[j], PQSB_TAG_LEN, c) == PQSB_OK);
        CHECK(memcmp(c, keys_a.commitment[j], PQSB_COMMIT_LEN) == 0);
    }
}

static void test_determinism_and_separation(const secp256k1_context *ctx) {
    uint8_t ikm[32];
    size_t i;

    for (i = 0; i < sizeof ikm; i++) {
        ikm[i] = (uint8_t)i;
    }
    CHECK(pqsb_keys_derive(ctx, ikm, 80, &keys_b) == PQSB_OK);
    CHECK(memcmp(&keys_a, &keys_b, sizeof keys_a) == 0);

    /* Another level of the same vault key shares no secret (one lock, one set). */
    CHECK(pqsb_keys_derive(ctx, ikm, 88, &keys_b) == PQSB_OK);
    CHECK(memcmp(keys_a.k_ord, keys_b.k_ord, 32) != 0);
    for (i = 0; i < PQSB_N; i++) {
        size_t j;
        for (j = 0; j < PQSB_N; j++) {
            CHECK(memcmp(keys_a.s[i], keys_b.s[j], 32) != 0);
        }
    }
    CHECK(pqsb_keys_derive(ctx, ikm, 81, &keys_b) == PQSB_ERR_PARAM);
    CHECK(pqsb_keys_derive(ctx, ikm, 0, &keys_b) == PQSB_ERR_PARAM);

    ikm[31] ^= 0x01;
    CHECK(pqsb_keys_derive(ctx, ikm, 80, &keys_b) == PQSB_OK);
    CHECK(memcmp(keys_a.k_ord, keys_b.k_ord, 32) != 0);
    for (i = 0; i < PQSB_N; i++) {
        CHECK(memcmp(keys_a.s[i], keys_b.s[i], 32) != 0);
    }
}

static void test_script_from_keys(void) {
    static const uint8_t lengths[PQSB_H] = {56, 59, 59, 59, 59, 59, 59, 59};
    static pqsb_script script;
    CHECK(pqsb_script_build(keys_a.commitment, lengths, keys_a.p_ord, &script) == PQSB_OK);
    CHECK(script.len == PQSB_SCRIPT_LEN && script.ops == PQSB_SCRIPT_OPS);
}

static void test_wipe(void) {
    static const pqsb_vault_keys zero;
    pqsb_keys_wipe(&keys_b);
    CHECK(memcmp(&keys_b, &zero, sizeof zero) == 0);
}

void test_keys(void) {
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    CHECK(ctx != NULL);
    if (ctx == NULL) {
        return;
    }
    test_known_answer(ctx);
    test_public_parts();
    test_determinism_and_separation(ctx);
    test_script_from_keys();
    test_wipe();
    pqsb_keys_wipe(&keys_a);
    secp256k1_context_destroy(ctx);
}
