/*
 * The GPU job contract (src/gpujob.h), without a GPU: a software model of
 * the WGSL kernel that reads nothing but the job buffer. Its hits and probe
 * records must be exactly what the core expects, and feeding its hits to
 * pqsb_spend_check must produce a spend. ts/kernel.ts implements this model.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include <stdio.h>
#include <string.h>

#include <mbedtls/sha256.h>

#include "gpujob.h"
#include "hash.h"
#include "modq.h"
#include "pqsb.h"
#include "test.h"
#include "tx.h"
#include "u256.h"

#define SELFTEST_COUNT 4096u
#define MAX_HITS 256u
#define SEARCH_LIMIT ((uint64_t)1 << 22)
#define FUNDING_MAX 160

static uint32_t job[PQSB_GPU_JOB_WORDS];
static uint32_t hits[2 * MAX_HITS];
static uint32_t records[PQSB_GPU_PROBE_MAX * PQSB_GPU_PROBE_WORDS];
static uint8_t spend_tx[PQSB_TX_MAX];

static void words_to_bytes(const uint32_t *words, size_t n, uint8_t *out) {
    size_t i;
    for (i = 0; i < n; i++) {
        out[4 * i] = (uint8_t)(words[i] >> 24);
        out[4 * i + 1] = (uint8_t)(words[i] >> 16);
        out[4 * i + 2] = (uint8_t)(words[i] >> 8);
        out[4 * i + 3] = (uint8_t)words[i];
    }
}

/* SHA256d of the message a hash descriptor stands for, with `value` inserted. */
static void model_hash(const uint32_t *desc, const uint8_t value[32], uint8_t out[32]) {
    mbedtls_sha256_context ctx;
    uint8_t tail[4 * PQSB_GPU_TAIL_WORDS];
    uint8_t inner[32];
    uint32_t insert = desc[PQSB_GPU_HASH_INSERT];
    uint32_t i;

    words_to_bytes(desc + PQSB_GPU_HASH_TAIL, PQSB_GPU_TAIL_WORDS, tail);
    for (i = 0; i < 32; i++) {
        tail[insert + i] |= value[i];
    }
    mbedtls_sha256_init(&ctx);
    (void)mbedtls_sha256_starts(&ctx, 0);
    for (i = 0; i < 8; i++) {
        ctx.state[i] = desc[PQSB_GPU_HASH_MID + i];
    }
    for (i = 0; i < desc[PQSB_GPU_HASH_BLOCKS]; i++) {
        (void)mbedtls_internal_sha256_process(&ctx, tail + 64 * i);
    }
    words_to_bytes(ctx.state, 8, inner);
    (void)pqsb_sha256(inner, sizeof inner, out);
    mbedtls_sha256_free(&ctx);
}

/* d_1 of a counter: nonce, hashOutputs, z_0, z_1, then 2 (z_1 - z_0) mod q. */
static void model_challenge(uint64_t counter, uint8_t d[32]) {
    uint8_t key[32];
    uint8_t nonce[32];
    uint8_t hash_outputs[32];
    uint8_t z0[32];
    uint8_t z1[32];

    words_to_bytes(job + PQSB_GPU_OFF_NONCE_KEY, 8, key);
    (void)pqsb_nonce_derive(key, counter, nonce);
    model_hash(job + PQSB_GPU_OFF_OUTPUTS, nonce, hash_outputs);
    model_hash(job + PQSB_GPU_OFF_Z0, hash_outputs, z0);
    model_hash(job + PQSB_GPU_OFF_Z1, hash_outputs, z1);
    pqsb_modq_reduce(z0);
    pqsb_modq_reduce(z1);
    pqsb_modq_sub(d, z1, z0);
    pqsb_modq_add(d, d, d);
}

/* Binary search over the ascending interval lows, then one compare with the high. */
static int model_in_window(const uint8_t d[32]) {
    const uint32_t *lows = job + PQSB_GPU_OFF_TABLE;
    const uint32_t *highs = lows + 8 * job[PQSB_GPU_OFF_INTERVALS];
    uint8_t bound[32];
    uint32_t first = 0;
    uint32_t len = job[PQSB_GPU_OFF_INTERVALS];

    while (len > 0) {
        uint32_t half = len >> 1;
        uint32_t mid = first + half;
        words_to_bytes(lows + 8 * mid, 8, bound);
        if (pqsb_u256_cmp(d, bound) >= 0) {
            first = mid + 1;
            len = len - half - 1;
        } else {
            len = half;
        }
    }
    if (first == 0) {
        return 0;
    }
    words_to_bytes(highs + 8 * (first - 1), 8, bound);
    return pqsb_u256_cmp(d, bound) <= 0;
}

static uint32_t model_search(uint64_t start, uint32_t count) {
    uint8_t d[32];
    uint32_t n = 0;
    uint32_t i;
    for (i = 0; i < count; i++) {
        uint64_t counter = start + i;
        model_challenge(counter, d);
        if (model_in_window(d) && n < MAX_HITS) {
            hits[2 * n] = (uint32_t)(counter >> 32);
            hits[2 * n + 1] = (uint32_t)counter;
            n++;
        }
    }
    return n;
}

static void model_probe(uint64_t counter, uint32_t count) {
    uint8_t d[32];
    uint32_t i;
    unsigned w;
    memset(records, 0, sizeof records);
    for (i = 0; i < count; i++) {
        uint32_t *record = records + (size_t)i * PQSB_GPU_PROBE_WORDS;
        model_challenge(counter + i, d);
        for (w = 0; w < 8; w++) {
            record[w] = ((uint32_t)d[4 * w] << 24) | ((uint32_t)d[4 * w + 1] << 16) |
                        ((uint32_t)d[4 * w + 2] << 8) | (uint32_t)d[4 * w + 3];
        }
        record[8] = (uint32_t)model_in_window(d);
    }
    records[PQSB_GPU_PROBE_WORDS - 1] = pqsb_gpu_table_digest(job);
}

/*
 * The job's shape: the byte offset of the hashed value in each message and
 * the blocks after it. The outputs hash follows the sizes of the outputs;
 * the two digests are fixed by the lock's script: z_0 signs all 2,686
 * bytes of it, z_1 the 142 bytes after the first OP_CODESEPARATOR, whose
 * message ends within the block that holds the hashed outputs.
 */
static void check_job_shape(uint32_t outputs_insert, uint32_t outputs_blocks) {
    static const uint32_t digest_insert[2] = {53, 3};
    static const uint32_t digest_blocks[2] = {2, 1};
    unsigned k;
    CHECK(job[PQSB_GPU_OFF_VERSION] == PQSB_GPU_LAYOUT_VERSION);
    CHECK(job[PQSB_GPU_OFF_INTERVALS] == 4 * PQSB_N);
    CHECK(job[PQSB_GPU_OFF_OUTPUTS + PQSB_GPU_HASH_INSERT] == outputs_insert);
    CHECK(job[PQSB_GPU_OFF_OUTPUTS + PQSB_GPU_HASH_BLOCKS] == outputs_blocks);
    for (k = 0; k < 2; k++) {
        const uint32_t *desc = job + PQSB_GPU_OFF_Z0 + k * PQSB_GPU_HASH_WORDS;
        CHECK(desc[PQSB_GPU_HASH_INSERT] == digest_insert[k]);
        CHECK(desc[PQSB_GPU_HASH_BLOCKS] == digest_blocks[k]);
    }
}

/* `count` P2WPKH outputs of 20,000 sat in the format of pqsb_spend_begin; returns the length. */
static uint32_t p2wpkh_outputs(uint8_t *out, unsigned count) {
    unsigned i;
    for (i = 0; i < count; i++) {
        uint8_t *o = out + 31 * i;
        memset(o, 0, 31);
        o[0] = 0x20;
        o[1] = 0x4e;
        o[8] = 22;
        o[10] = 0x14;
        memset(o + 11, (int)(0x61 + i), 20);
    }
    return 31 * count;
}

/* Payment plus change: the nonce falls wholly in the last block, one block less to hash. */
static void test_selftest_other_shape(void) {
    uint8_t outputs[2 * 31];
    uint32_t len = p2wpkh_outputs(outputs, 2);
    uint32_t n;

    CHECK(pqsb_gpu_selftest_begin(outputs, len) == PQSB_OK);
    CHECK(pqsb_spend_gpu_job(job, PQSB_GPU_JOB_WORDS) == PQSB_OK);
    check_job_shape(9, 1);
    n = model_search(0, SELFTEST_COUNT);
    CHECK(n >= 4 && n <= 24);
    CHECK(pqsb_gpu_selftest_expect(0, SELFTEST_COUNT, hits, n) == PQSB_OK);
    model_probe(PQSB_GPU_PROBE_BASE, 8);
    CHECK(pqsb_spend_gpu_probe(PQSB_GPU_PROBE_BASE, 8, records) == PQSB_OK);
    pqsb_spend_end();
}

static void test_selftest_session(void) {
    uint8_t outputs[31];
    uint8_t txid[PQSB_TXID_LEN];
    uint32_t outputs_len = p2wpkh_outputs(outputs, 1);
    uint32_t tx_len = 0;
    uint32_t weight = 0;
    uint32_t n;

    CHECK(pqsb_spend_gpu_job(job, PQSB_GPU_JOB_WORDS) == PQSB_ERR_STATE);
    CHECK(pqsb_gpu_selftest_expect(0, 16, hits, 0) == PQSB_ERR_STATE);
    CHECK(pqsb_gpu_selftest_begin(outputs, 0) == PQSB_ERR_OUTPUT);
    CHECK(pqsb_gpu_selftest_begin(NULL, outputs_len) == PQSB_ERR_OUTPUT);
    CHECK(pqsb_gpu_selftest_begin(outputs, outputs_len) == PQSB_OK);
    CHECK(pqsb_gpu_selftest_begin(outputs, outputs_len) == PQSB_ERR_STATE);

    /* A self-test session never searches, checks or returns a spend. */
    CHECK(pqsb_spend_search(1) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_check(0) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_result(spend_tx, sizeof spend_tx, &tx_len, txid, &weight) == PQSB_ERR_STATE);

    CHECK(pqsb_spend_gpu_probe(PQSB_GPU_PROBE_BASE, 1, records) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_gpu_job(job, PQSB_GPU_JOB_WORDS - 1) == PQSB_ERR_PARAM);
    CHECK(pqsb_spend_gpu_job(job, PQSB_GPU_JOB_WORDS) == PQSB_OK);
    check_job_shape(42, 2);

    /* The model's hit list is exactly the core's, about 2^-8.2 of the counters. */
    n = model_search(0, SELFTEST_COUNT);
    printf("gpu job selftest: %u position-1 hits in %u counters\n", n, SELFTEST_COUNT);
    CHECK(n >= 4 && n <= 24);
    CHECK(pqsb_gpu_selftest_expect(0, SELFTEST_COUNT, hits, n) == PQSB_OK);

    /* One hit missing, one hit altered, one extra: all rejected. */
    CHECK(pqsb_gpu_selftest_expect(0, SELFTEST_COUNT, hits, n - 1) == PQSB_ERR_GPU);
    hits[1] ^= 1;
    CHECK(pqsb_gpu_selftest_expect(0, SELFTEST_COUNT, hits, n) == PQSB_ERR_GPU);
    hits[1] ^= 1;
    hits[2 * n] = 0;
    hits[2 * n + 1] = SELFTEST_COUNT - 1;
    CHECK(pqsb_gpu_selftest_expect(0, SELFTEST_COUNT, hits, n + 1) == PQSB_ERR_GPU);
    CHECK(pqsb_gpu_selftest_expect(0, PQSB_GPU_EXPECT_MAX + 1, hits, n) == PQSB_ERR_PARAM);

    /* Probe records: d_1, the match flag and the table digest. */
    model_probe(PQSB_GPU_PROBE_BASE, PQSB_GPU_PROBE_MAX);
    CHECK(pqsb_spend_gpu_probe(PQSB_GPU_PROBE_BASE, PQSB_GPU_PROBE_MAX, records) == PQSB_OK);
    CHECK(pqsb_spend_gpu_probe(0, PQSB_GPU_PROBE_MAX, records) == PQSB_ERR_PARAM);
    records[3] ^= 0x100;
    CHECK(pqsb_spend_gpu_probe(PQSB_GPU_PROBE_BASE, PQSB_GPU_PROBE_MAX, records) == PQSB_ERR_GPU);
    records[3] ^= 0x100;
    records[8] ^= 1;
    CHECK(pqsb_spend_gpu_probe(PQSB_GPU_PROBE_BASE, PQSB_GPU_PROBE_MAX, records) == PQSB_ERR_GPU);
    records[8] ^= 1;
    records[PQSB_GPU_PROBE_WORDS - 1] ^= 1;
    CHECK(pqsb_spend_gpu_probe(PQSB_GPU_PROBE_BASE, PQSB_GPU_PROBE_MAX, records) == PQSB_ERR_GPU);

    pqsb_spend_end();
    CHECK(pqsb_spend_gpu_job(job, PQSB_GPU_JOB_WORDS) == PQSB_ERR_STATE);
}

/* A real level-64 spend found the way the worker does: the filter proposes, the core checks. */
static void test_filter_then_check(void) {
    static uint8_t funding[FUNDING_MAX];
    uint8_t vault_key[PQSB_VAULT_KEY_LEN];
    uint8_t spk[PQSB_SCRIPT_PUBKEY_LEN];
    uint8_t outputs[9 + 22];
    uint8_t txid[PQSB_TXID_LEN];
    uint32_t tx_len = 0;
    uint32_t weight = 0;
    uint32_t candidates = 0;
    uint64_t start;
    size_t pos = 0;
    unsigned i;
    int found = 0;

    for (i = 0; i < sizeof vault_key; i++) {
        vault_key[i] = (uint8_t)(0x3c ^ (i * 5));
    }
    CHECK(pqsb_vault_script_pubkey(vault_key, 64, PQSB_NETWORK_TEST, spk) == PQSB_OK);

    /* Funding: version, 1 input, 1 output of 100,000 sat to the vault, locktime. */
    memset(funding, 0, sizeof funding);
    funding[0] = 0x02;
    funding[4] = 0x01;
    memset(funding + 5, 0xcd, 32);
    memset(funding + 42, 0xff, 4);
    funding[46] = 0x01;
    funding[47] = 0xa0;
    funding[48] = 0x86;
    funding[49] = 0x01;
    funding[55] = sizeof spk;
    memcpy(funding + 56, spk, sizeof spk);
    pos = 56 + sizeof spk + 4;

    /* Payment of 98,000 sat to a P2WPKH script. */
    memset(outputs, 0, sizeof outputs);
    outputs[0] = 0xd0;
    outputs[1] = 0x7e;
    outputs[2] = 0x01;
    outputs[8] = 22;
    outputs[10] = 0x14;
    memset(outputs + 11, 0x66, 20);

    CHECK(pqsb_spend_begin(vault_key, 64, PQSB_NETWORK_TEST, funding, (uint32_t)pos, 0, outputs,
                           sizeof outputs, 2000) == PQSB_OK);
    CHECK(pqsb_spend_gpu_job(job, PQSB_GPU_JOB_WORDS) == PQSB_OK);
    check_job_shape(42, 2);
    model_probe(PQSB_GPU_PROBE_BASE + 5, 8);
    CHECK(pqsb_spend_gpu_probe(PQSB_GPU_PROBE_BASE + 5, 8, records) == PQSB_OK);
    CHECK(pqsb_gpu_selftest_expect(0, 16, hits, 0) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_check(PQSB_GPU_PROBE_BASE) == PQSB_ERR_PARAM);

    for (start = 0; start < SEARCH_LIMIT && !found; start += SELFTEST_COUNT) {
        uint32_t n = model_search(start, SELFTEST_COUNT);
        uint32_t k;

        /* A counter the filter did not propose is reported as a GPU mismatch. */
        if (start == 0) {
            uint64_t miss = 0;
            for (k = 0; k < n && miss == hits[2 * k + 1]; k++) {
                miss++;
            }
            CHECK(pqsb_spend_check(miss) == PQSB_GPU_MISMATCH);
        }
        for (k = 0; k < n && !found; k++) {
            int rc = pqsb_spend_check(((uint64_t)hits[2 * k] << 32) | hits[2 * k + 1]);
            candidates++;
            CHECK(rc == 0 || rc == 1);
            found = rc == 1;
        }
    }
    CHECK(found);
    if (found) {
        CHECK(pqsb_spend_result(spend_tx, sizeof spend_tx, &tx_len, txid, &weight) == PQSB_OK);
        printf("gpu job level 64: spend found after %u candidates checked, %u bytes\n", candidates, tx_len);
    }
    pqsb_spend_end();
    pqsb_zeroize(job, sizeof job);
}

void test_gpujob(void) {
    CHECK(pqsb_selftest() == PQSB_OK);
    test_selftest_session();
    test_selftest_other_shape();
    test_filter_then_check();
}
