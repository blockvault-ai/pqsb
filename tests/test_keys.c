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
    CHECK(pqsb_keys_derive(ctx, ikm, &keys_a) == PQSB_OK);
    CHECK(equals_hex(keys_a.k_ord, 32, "491d83a43d7242f17c2ba2e8f40f973baa38e5835a7d4f61717ed42631336589"));
    CHECK(equals_hex(keys_a.s[0], 32, "6d2ec2e39ded5184d247324b79191b5d23ccc7a7ff91347a5c3eab566d6f00ef"));
    CHECK(equals_hex(keys_a.s[PQSB_N - 1], 32,
                     "5b616a159fc175c88d79798d0a170ceee283ed088f1ea9506fe4480f07439384"));

    CHECK(pqsb_sha256(&keys_a.s[0][0], sizeof keys_a.s, digest) == PQSB_OK);
    CHECK(equals_hex(digest, 32, "2519b83d734217e374d12ea1b01bd7faed52b7425521c96c642b25a408d3b863"));
    CHECK(pqsb_sha256(&keys_a.opening[0][0], sizeof keys_a.opening, digest) == PQSB_OK);
    CHECK(equals_hex(digest, 32, "564aa4de738b4087d43a1beb81e2048fabd2fb15da44cf60449515a82b3d5376"));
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
    CHECK(pqsb_keys_derive(ctx, ikm, &keys_b) == PQSB_OK);
    CHECK(memcmp(&keys_a, &keys_b, sizeof keys_a) == 0);

    ikm[31] ^= 0x01;
    CHECK(pqsb_keys_derive(ctx, ikm, &keys_b) == PQSB_OK);
    CHECK(memcmp(keys_a.k_ord, keys_b.k_ord, 32) != 0);
    for (i = 0; i < PQSB_N; i++) {
        CHECK(memcmp(keys_a.s[i], keys_b.s[i], 32) != 0);
    }
}

static void test_script_from_keys(void) {
    static const uint8_t lengths[PQSB_H] = {56, 59, 59, 59, 59, 59, 59, 59, 59};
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
