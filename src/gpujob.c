/*
 * The SHA-256 midstates come from the Mbed TLS contexts of the digest plan.
 * Reading a context's state needs its private fields; Mbed TLS provides
 * this switch for that purpose. No hashing is implemented here.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "gpujob.h"

#include <string.h>

#include <mbedtls/sha256.h>

#include "hash.h"
#include "pqsb.h"
#include "u256.h"

#define BLOCK_LEN 64
#define TAIL_BYTES (4 * PQSB_GPU_TAIL_WORDS)
#define VALUE_LEN 32
#define PADDING_MIN 9
#define FNV_OFFSET 2166136261u
#define FNV_PRIME 16777619u

/* The public header states the size as a literal; it must be this layout's. */
typedef char pqsb_gpu_size_check[(PQSB_GPU_WORDS == PQSB_GPU_JOB_WORDS) ? 1 : -1];

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/*
 * Descriptor of SHA256(absorbed || value || suffix), where ctx has absorbed
 * everything before the 32-byte value.
 */
static int build_hash(uint32_t *desc, const mbedtls_sha256_context *ctx, const uint8_t *suffix,
                      size_t suffix_len) {
    uint8_t tail[TAIL_BYTES];
    uint64_t absorbed = ((uint64_t)ctx->total[1] << 32) | ctx->total[0];
    uint64_t bits = (absorbed + VALUE_LEN + suffix_len) * 8;
    size_t insert = (size_t)(absorbed % BLOCK_LEN);
    size_t end = insert + VALUE_LEN + suffix_len;
    size_t blocks = 2;
    size_t i;

    if (end + PADDING_MIN > TAIL_BYTES) {
        return PQSB_ERR_INTERNAL;
    }
    if (end + PADDING_MIN <= BLOCK_LEN) {
        blocks = 1;
    }
    memset(tail, 0, sizeof tail);
    memcpy(tail, ctx->buffer, insert);
    if (suffix_len > 0) {
        memcpy(tail + insert + VALUE_LEN, suffix, suffix_len);
    }
    tail[end] = 0x80;
    for (i = 0; i < 8; i++) {
        tail[blocks * BLOCK_LEN - 1 - i] = (uint8_t)(bits >> (8 * i));
    }

    for (i = 0; i < 8; i++) {
        desc[PQSB_GPU_HASH_MID + i] = ctx->state[i];
    }
    desc[PQSB_GPU_HASH_BLOCKS] = (uint32_t)blocks;
    desc[PQSB_GPU_HASH_INSERT] = (uint32_t)insert;
    desc[PQSB_GPU_HASH_INSERT + 1] = 0;
    desc[PQSB_GPU_HASH_INSERT + 2] = 0;
    for (i = 0; i < PQSB_GPU_TAIL_WORDS; i++) {
        desc[PQSB_GPU_HASH_TAIL + i] = load_be32(tail + 4 * i);
    }
    return PQSB_OK;
}

/*
 * What the kernel does with a descriptor, using only the descriptor and
 * the Mbed TLS block function: the double hash of the message with `value`
 * in place.
 */
static int model_hash(const uint32_t *desc, const uint8_t value[VALUE_LEN], uint8_t out[32]) {
    mbedtls_sha256_context ctx;
    uint8_t tail[TAIL_BYTES];
    uint8_t inner[32];
    uint32_t blocks = desc[PQSB_GPU_HASH_BLOCKS];
    uint32_t insert = desc[PQSB_GPU_HASH_INSERT];
    size_t i;
    int rc = PQSB_OK;

    if (blocks < 1 || blocks > 2 || insert >= BLOCK_LEN) {
        return PQSB_ERR_INTERNAL;
    }
    for (i = 0; i < PQSB_GPU_TAIL_WORDS; i++) {
        store_be32(tail + 4 * i, desc[PQSB_GPU_HASH_TAIL + i]);
    }
    for (i = 0; i < VALUE_LEN; i++) {
        tail[insert + i] |= value[i];
    }

    mbedtls_sha256_init(&ctx);
    if (mbedtls_sha256_starts(&ctx, 0) != 0) {
        rc = PQSB_ERR_INTERNAL;
    }
    for (i = 0; i < 8; i++) {
        ctx.state[i] = desc[PQSB_GPU_HASH_MID + i];
    }
    for (i = 0; rc == PQSB_OK && i < blocks; i++) {
        if (mbedtls_internal_sha256_process(&ctx, tail + BLOCK_LEN * i) != 0) {
            rc = PQSB_ERR_INTERNAL;
        }
    }
    for (i = 0; i < 8; i++) {
        store_be32(inner + 4 * i, ctx.state[i]);
    }
    if (rc == PQSB_OK) {
        rc = pqsb_sha256(inner, sizeof inner, out);
    }
    mbedtls_sha256_free(&ctx);
    pqsb_zeroize(tail, sizeof tail);
    pqsb_zeroize(inner, sizeof inner);
    return rc;
}

/* Each descriptor must reproduce the reference digests for a probe value. */
static int check_hashes(const pqsb_search *s, const uint32_t *job) {
    uint8_t probe[VALUE_LEN];
    uint8_t want[32];
    uint8_t got[32];
    unsigned k;
    size_t i;

    for (i = 0; i < sizeof probe; i++) {
        probe[i] = (uint8_t)(0xc3u ^ (i * 29u));
    }
    if (pqsb_plan_hash_outputs(&s->plan, probe, want) != PQSB_OK ||
        model_hash(job + PQSB_GPU_OFF_OUTPUTS, probe, got) != PQSB_OK || memcmp(want, got, 32) != 0) {
        return PQSB_ERR_INTERNAL;
    }
    for (k = 0; k < 2; k++) {
        const uint32_t *desc = job + PQSB_GPU_OFF_Z0 + k * PQSB_GPU_HASH_WORDS;
        if (pqsb_plan_digest(&s->plan, probe, k, want) != PQSB_OK ||
            model_hash(desc, probe, got) != PQSB_OK || memcmp(want, got, 32) != 0) {
            return PQSB_ERR_INTERNAL;
        }
    }
    return PQSB_OK;
}

static void store_u256(uint32_t *words, const uint8_t v[32]) {
    size_t i;
    for (i = 0; i < 8; i++) {
        words[i] = load_be32(v + 4 * i);
    }
}

/*
 * Two intervals per centre, ascending. Any carry, borrow or overlap means
 * the separation of SPEC.md 3.3 does not hold: fail instead of exporting.
 */
static int build_table(const pqsb_search *s, uint32_t *job) {
    uint32_t *lows = job + PQSB_GPU_OFF_TABLE;
    uint32_t *highs = lows + 8 * PQSB_GPU_INTERVALS;
    const uint8_t *lo = s->lo[0];
    const uint8_t *hi = s->hi[0];
    uint8_t bound[4][32];
    uint8_t previous_high[32];
    size_t k;
    int rc = PQSB_OK;

    memset(previous_high, 0, sizeof previous_high);
    for (k = 0; rc == PQSB_OK && k < PQSB_SIGNED_VALUES; k++) {
        const uint8_t *u = s->u[k];
        if (pqsb_u256_sub(bound[0], u, hi) != 0 || pqsb_u256_sub(bound[1], u, lo) != 0 ||
            pqsb_u256_add(bound[2], u, lo) != 0 || pqsb_u256_add(bound[3], u, hi) != 0 ||
            pqsb_u256_cmp(bound[0], previous_high) <= 0 || pqsb_u256_cmp(bound[0], bound[1]) > 0 ||
            pqsb_u256_cmp(bound[1], bound[2]) >= 0 || pqsb_u256_cmp(bound[2], bound[3]) > 0) {
            rc = PQSB_ERR_INTERNAL;
            break;
        }
        store_u256(lows + 16 * k, bound[0]);
        store_u256(highs + 16 * k, bound[1]);
        store_u256(lows + 16 * k + 8, bound[2]);
        store_u256(highs + 16 * k + 8, bound[3]);
        memcpy(previous_high, bound[3], 32);
    }
    pqsb_zeroize(bound, sizeof bound);
    pqsb_zeroize(previous_high, sizeof previous_high);
    return rc;
}

int pqsb_gpu_job_build(const pqsb_search *s, const uint8_t nonce_key[PQSB_NONCE_KEY_LEN], uint32_t *job) {
    int rc;

    memset(job, 0, 4 * (size_t)PQSB_GPU_WORDS);
    job[PQSB_GPU_OFF_VERSION] = PQSB_GPU_LAYOUT_VERSION;
    job[PQSB_GPU_OFF_INTERVALS] = PQSB_GPU_INTERVALS;
    store_u256(job + PQSB_GPU_OFF_NONCE_KEY, nonce_key);

    rc = build_hash(job + PQSB_GPU_OFF_OUTPUTS, &s->plan.outputs, NULL, 0);
    if (rc == PQSB_OK) {
        rc = build_hash(job + PQSB_GPU_OFF_Z0, &s->plan.context[0], s->plan.tail, sizeof s->plan.tail);
    }
    if (rc == PQSB_OK) {
        rc = build_hash(job + PQSB_GPU_OFF_Z1, &s->plan.context[1], s->plan.tail, sizeof s->plan.tail);
    }
    if (rc == PQSB_OK) {
        rc = check_hashes(s, job);
    }
    if (rc == PQSB_OK) {
        rc = build_table(s, job);
    }
    if (rc != PQSB_OK) {
        pqsb_zeroize(job, 4 * (size_t)PQSB_GPU_WORDS);
    }
    return rc;
}

uint32_t pqsb_gpu_table_digest(const uint32_t *job) {
    uint32_t acc = FNV_OFFSET;
    size_t i;
    for (i = PQSB_GPU_OFF_TABLE; i < PQSB_GPU_WORDS; i++) {
        acc = (acc ^ job[i]) * FNV_PRIME;
    }
    return acc;
}
