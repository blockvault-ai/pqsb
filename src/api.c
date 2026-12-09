/*
 * Public API of pqsb.h (SPEC.md 0.2): input validation, the single spend
 * session, and the release checks. Every secret lives in g_session and is
 * wiped on a hit, on an error and on pqsb_spend_end().
 */
#include "pqsb.h"

#include <string.h>

#include <secp256k1.h>

#include "constants.h"
#include "funding.h"
#include "gpujob.h"
#include "hash.h"
#include "keys.h"
#include "release.h"
#include "rng.h"
#include "script.h"
#include "search.h"
#include "tx.h"

#define MAX_MONEY 2100000000000000ull
#define APP_OUTS_MAX (PQSB_MAX_OUTS - 1)
#define SPEND_VERSION 2u
#define SPEND_SEQUENCE 0xfffffffdu
#define SELFTEST_LEVEL 64u
#define SELFTEST_VALUE 100000u

typedef enum {
    PHASE_IDLE = 0,
    PHASE_SEARCHING,
    PHASE_FOUND
} session_phase;

typedef struct {
    session_phase phase;
    /* GPU self-test session: fixed public keys; it can never produce a spend. */
    int selftest;
    /* Digest of the interval table of the last exported GPU job. */
    int job_exported;
    uint32_t table_digest;
    pqsb_vault_keys keys;
    pqsb_search search;
    pqsb_spend spend;
    uint8_t nonce_key[PQSB_NONCE_KEY_LEN];
    uint8_t script_pubkey[PQSB_SCRIPT_PUBKEY_LEN];
    uint64_t next_counter;
    uint64_t tries;
} session;

static session g_session;
static secp256k1_context *g_ctx;
static int g_selftest_passed;

/* One context per module, blinded with fresh randomness as libsecp256k1 recommends. */
static const secp256k1_context *context(void) {
    uint8_t seed[32];
    if (g_ctx != NULL) {
        return g_ctx;
    }
    if (pqsb_random(seed, sizeof seed) != PQSB_OK) {
        return NULL;
    }
    g_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (g_ctx != NULL && !secp256k1_context_randomize(g_ctx, seed)) {
        secp256k1_context_destroy(g_ctx);
        g_ctx = NULL;
    }
    pqsb_zeroize(seed, sizeof seed);
    return g_ctx;
}

static void session_wipe(void) {
    pqsb_search_free(&g_session.search);
    pqsb_zeroize(&g_session, sizeof g_session);
}

static int level_allowed(uint32_t level, uint32_t network) {
    if (level == 80 || level == 88) {
        return network == PQSB_NETWORK_MAINNET || network == PQSB_NETWORK_TEST;
    }
    if (level == 64 || level == 72) {
        return network == PQSB_NETWORK_TEST;
    }
    return 0;
}

/* An all-zero key is a wiped or never-filled buffer, not a key. */
static int key_is_zero(const uint8_t *key) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < PQSB_VAULT_KEY_LEN; i++) {
        acc |= key[i];
    }
    return acc == 0;
}

/* Standard output templates and their dust limits at 3 sat/vB (Bitcoin Core policy). */
static int output_dust_limit(const pqsb_txout *o, uint64_t *dust) {
    const uint8_t *s = o->script;
    if (o->script_len == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) {
        *dust = 546;
        return 1;
    }
    if (o->script_len == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87) {
        *dust = 540;
        return 1;
    }
    if (o->script_len == 22 && s[0] == 0x00 && s[1] == 0x14) {
        *dust = 294;
        return 1;
    }
    if (o->script_len == 34 && (s[0] == 0x00 || s[0] == 0x51) && s[1] == 0x20) {
        *dust = 330;
        return 1;
    }
    return 0;
}

static uint64_t read_u64le(const uint8_t *p) {
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < 8; i++) {
        v |= (uint64_t)p[i] << (8 * i);
    }
    return v;
}

/*
 * Spend template (SPEC.md 5.1) from the caller's outputs plus the nonce
 * output. Rejects anything that is not 1..3 standard outputs above dust.
 */
static int build_template(pqsb_tx *tx, const uint8_t *outputs, uint32_t outputs_len) {
    static const uint8_t zero_nonce[PQSB_NONCE_LEN];
    size_t pos = 0;

    memset(tx, 0, sizeof *tx);
    tx->version = SPEND_VERSION;
    tx->sequence = SPEND_SEQUENCE;
    tx->locktime = 0;
    if (outputs == NULL) {
        return PQSB_ERR_OUTPUT;
    }
    while (pos < outputs_len) {
        pqsb_txout *o = &tx->out[tx->n_out];
        uint64_t dust = 0;
        size_t script_len;
        if (tx->n_out == APP_OUTS_MAX || outputs_len - pos < 9) {
            return PQSB_ERR_OUTPUT;
        }
        o->value = read_u64le(outputs + pos);
        script_len = outputs[pos + 8];
        pos += 9;
        if (script_len == 0 || script_len > PQSB_OUT_SCRIPT_MAX || outputs_len - pos < script_len) {
            return PQSB_ERR_OUTPUT;
        }
        o->script_len = script_len;
        memcpy(o->script, outputs + pos, script_len);
        pos += script_len;
        if (!output_dust_limit(o, &dust) || o->value < dust || o->value > MAX_MONEY) {
            return PQSB_ERR_OUTPUT;
        }
        tx->n_out++;
    }
    if (tx->n_out == 0) {
        return PQSB_ERR_OUTPUT;
    }
    pqsb_tx_set_nonce_output(tx, tx->n_out, zero_nonce);
    tx->n_out++;
    return PQSB_OK;
}

/* SPEC.md 0.2 fee sanity: a signature spent on a wrong fee cannot be redone. */
static int check_fee(const pqsb_tx *tx, uint32_t level, uint64_t max_fee) {
    uint64_t sum = 0;
    uint64_t fee;
    uint64_t vsize;
    uint32_t weight = 0;
    size_t i;

    if (tx->prev_value == 0 || tx->prev_value > MAX_MONEY) {
        return PQSB_ERR_FEE;
    }
    for (i = 0; i < tx->n_out; i++) {
        sum += tx->out[i].value;
    }
    if (sum >= tx->prev_value) {
        return PQSB_ERR_FEE;
    }
    fee = tx->prev_value - sum;
    if (pqsb_release_weight_bound(tx, level, &weight) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    vsize = ((uint64_t)weight + 3) / 4;
    if (fee > max_fee || fee < vsize * PQSB_FEE_RATE_MIN || fee > vsize * PQSB_FEE_RATE_MAX) {
        return PQSB_ERR_FEE;
    }
    return PQSB_OK;
}

static int pays_script(const pqsb_tx *tx, const uint8_t script_pubkey[PQSB_SCRIPT_PUBKEY_LEN]) {
    size_t i;
    for (i = 0; i < tx->n_out; i++) {
        if (tx->out[i].script_len == PQSB_SCRIPT_PUBKEY_LEN &&
            memcmp(tx->out[i].script, script_pubkey, PQSB_SCRIPT_PUBKEY_LEN) == 0) {
            return 1;
        }
    }
    return 0;
}

PQSB_API int pqsb_selftest(void) {
    if (!g_selftest_passed) {
        if (pqsb_core_selftest() != PQSB_OK || !pqsb_random_selftest()) {
            return PQSB_ERR_SELFTEST;
        }
        g_selftest_passed = 1;
    }
    return PQSB_OK;
}

/* Shared entry checks of the calls that take a vault key. */
static int check_vault_request(const uint8_t *vault_key, uint32_t level, uint32_t network) {
    if (pqsb_selftest() != PQSB_OK) {
        return PQSB_ERR_SELFTEST;
    }
    if (!level_allowed(level, network)) {
        return PQSB_ERR_LEVEL;
    }
    if (vault_key == NULL || key_is_zero(vault_key)) {
        return PQSB_ERR_PARAM;
    }
    return PQSB_OK;
}

PQSB_API int pqsb_vault_script_pubkey(const uint8_t *vault_key, uint32_t level, uint32_t network,
                                      uint8_t *script_pubkey) {
    /* Static: 11 KB of secrets kept off the stack, wiped before returning. */
    static pqsb_vault_keys keys;
    static pqsb_script script;
    const pqsb_vault_keys *derived = &keys;
    const secp256k1_context *ctx;
    uint8_t lengths[PQSB_H];
    int rc = check_vault_request(vault_key, level, network);

    if (rc != PQSB_OK) {
        return rc;
    }
    if (script_pubkey == NULL) {
        return PQSB_ERR_PARAM;
    }
    ctx = context();
    if (ctx == NULL) {
        return PQSB_ERR_RANDOM;
    }
    rc = pqsb_keys_derive(ctx, vault_key, level, &keys);
    if (rc == PQSB_OK) {
        rc = pqsb_level_lengths(level, lengths);
    }
    if (rc == PQSB_OK) {
        rc = pqsb_script_build(derived->commitment, lengths, derived->p_ord, &script);
    }
    if (rc == PQSB_OK) {
        rc = pqsb_script_pubkey(&script, script_pubkey);
    }
    pqsb_keys_wipe(&keys);
    pqsb_zeroize(&script, sizeof script);
    return rc;
}

PQSB_API int pqsb_estimate_spend(uint32_t level, const uint8_t *outputs, uint32_t outputs_len,
                                 uint32_t *weight) {
    pqsb_tx tx;
    int rc;
    if (weight == NULL) {
        return PQSB_ERR_PARAM;
    }
    if (!level_allowed(level, PQSB_NETWORK_TEST)) {
        return PQSB_ERR_LEVEL;
    }
    rc = build_template(&tx, outputs, outputs_len);
    if (rc != PQSB_OK) {
        return rc;
    }
    return pqsb_release_weight_bound(&tx, level, weight);
}

/*
 * Derives the keys and prepares the search for a validated template.
 * nonce_key is NULL for a real spend: the key then comes from the system
 * random source. On failure the session is wiped.
 */
static int session_start(const uint8_t *vault_key, uint32_t level, const pqsb_tx *tx,
                         const uint8_t *nonce_key) {
    const secp256k1_context *ctx = context();
    int rc;

    if (ctx == NULL) {
        return PQSB_ERR_RANDOM;
    }
    rc = pqsb_keys_derive(ctx, vault_key, level, &g_session.keys);
    if (rc == PQSB_OK) {
        rc = pqsb_search_init(&g_session.search, &g_session.keys, tx);
    }
    if (rc == PQSB_OK) {
        rc = pqsb_script_pubkey(&g_session.search.script, g_session.script_pubkey);
    }
    /* Change never returns to the vault being spent (SPEC.md 5.1). */
    if (rc == PQSB_OK && pays_script(tx, g_session.script_pubkey)) {
        rc = PQSB_ERR_OUTPUT;
    }
    if (rc == PQSB_OK && nonce_key != NULL) {
        memcpy(g_session.nonce_key, nonce_key, sizeof g_session.nonce_key);
    }
    if (rc == PQSB_OK && nonce_key == NULL) {
        rc = pqsb_random(g_session.nonce_key, sizeof g_session.nonce_key);
    }
    if (rc != PQSB_OK) {
        session_wipe();
        return rc;
    }
    g_session.phase = PHASE_SEARCHING;
    return PQSB_OK;
}

PQSB_API int pqsb_spend_begin(const uint8_t *vault_key, uint32_t level, uint32_t network,
                              const uint8_t *funding_tx, uint32_t funding_len, uint32_t prev_vout,
                              const uint8_t *outputs, uint32_t outputs_len, uint64_t max_fee) {
    pqsb_funding_output funded;
    pqsb_tx tx;
    int rc = check_vault_request(vault_key, level, network);

    if (rc != PQSB_OK) {
        return rc;
    }
    if (g_session.phase != PHASE_IDLE) {
        return PQSB_ERR_STATE;
    }

    /* Everything public is validated before any secret is derived. */
    rc = build_template(&tx, outputs, outputs_len);
    if (rc != PQSB_OK) {
        return rc;
    }
    rc = pqsb_funding_read(funding_tx, funding_len, prev_vout, &funded);
    if (rc != PQSB_OK) {
        return rc;
    }
    memcpy(tx.prev_txid, funded.txid, sizeof tx.prev_txid);
    tx.prev_vout = prev_vout;
    tx.prev_value = funded.value;
    rc = check_fee(&tx, level, max_fee);
    if (rc != PQSB_OK) {
        return rc;
    }

    rc = session_start(vault_key, level, &tx, NULL);
    if (rc != PQSB_OK) {
        return rc;
    }
    /* The output being spent must be this vault: its value is what gets signed. */
    if (funded.script_len != PQSB_SCRIPT_PUBKEY_LEN ||
        memcmp(funded.script, g_session.script_pubkey, PQSB_SCRIPT_PUBKEY_LEN) != 0) {
        session_wipe();
        return PQSB_ERR_FUNDING;
    }
    return PQSB_OK;
}

PQSB_API int pqsb_gpu_selftest_begin(const uint8_t *outputs, uint32_t outputs_len) {
    uint8_t vault_key[PQSB_VAULT_KEY_LEN];
    uint8_t nonce_key[PQSB_NONCE_KEY_LEN];
    pqsb_tx tx;
    unsigned i;
    int rc;

    if (pqsb_selftest() != PQSB_OK) {
        return PQSB_ERR_SELFTEST;
    }
    if (g_session.phase != PHASE_IDLE) {
        return PQSB_ERR_STATE;
    }

    /* Public constants: this vault is never funded and never signs. */
    for (i = 0; i < sizeof vault_key; i++) {
        vault_key[i] = (uint8_t)(i + 1);
        nonce_key[i] = (uint8_t)(0xa5u ^ i);
    }
    rc = build_template(&tx, outputs, outputs_len);
    if (rc != PQSB_OK) {
        return rc;
    }
    /* No fee rule applies: the input value is hashed, never spent. */
    memset(tx.prev_txid, 0x77, sizeof tx.prev_txid);
    tx.prev_vout = 0;
    tx.prev_value = SELFTEST_VALUE;
    rc = session_start(vault_key, SELFTEST_LEVEL, &tx, nonce_key);
    if (rc == PQSB_OK) {
        g_session.selftest = 1;
    }
    return rc;
}

static int searching(void) {
    return g_session.phase == PHASE_SEARCHING;
}

/* Only a real session may evaluate candidates and produce a spend. */
static int spending(void) {
    return searching() && !g_session.selftest;
}

PQSB_API int pqsb_spend_gpu_job(uint32_t *job, uint32_t cap_words) {
    int rc;
    if (!searching()) {
        return PQSB_ERR_STATE;
    }
    if (job == NULL || cap_words < PQSB_GPU_JOB_WORDS) {
        return PQSB_ERR_PARAM;
    }
    rc = pqsb_gpu_job_build(&g_session.search, g_session.nonce_key, job);
    if (rc != PQSB_OK) {
        session_wipe();
        return rc;
    }
    g_session.table_digest = pqsb_gpu_table_digest(job);
    g_session.job_exported = 1;
    return PQSB_OK;
}

/* d_1 of one counter and whether position 1 matches, as the kernel computes them. */
static int position1(uint64_t counter, uint8_t d[32]) {
    uint8_t nonce[PQSB_NONCE_LEN];
    int rc = pqsb_nonce_derive(g_session.nonce_key, counter, nonce);
    if (rc != PQSB_OK) {
        return rc;
    }
    rc = pqsb_search_position1(&g_session.search, nonce, d);
    pqsb_zeroize(nonce, sizeof nonce);
    return rc;
}

PQSB_API int pqsb_spend_gpu_probe(uint64_t counter, uint32_t count, const uint32_t *records) {
    uint8_t d[32];
    uint32_t i;
    int ok = 1;

    if (!searching() || !g_session.job_exported) {
        return PQSB_ERR_STATE;
    }
    if (records == NULL || count == 0 || count > PQSB_GPU_PROBE_MAX || counter < PQSB_GPU_PROBE_BASE ||
        counter > UINT64_MAX - count) {
        return PQSB_ERR_PARAM;
    }
    if (records[PQSB_GPU_PROBE_WORDS - 1] != g_session.table_digest) {
        ok = 0;
    }
    for (i = 0; ok && i < count; i++) {
        const uint32_t *record = records + (size_t)i * PQSB_GPU_PROBE_WORDS;
        int matched = position1(counter + i, d);
        unsigned w;
        if (matched < 0) {
            session_wipe();
            return matched;
        }
        for (w = 0; w < 8; w++) {
            uint32_t word = ((uint32_t)d[4 * w] << 24) | ((uint32_t)d[4 * w + 1] << 16) |
                            ((uint32_t)d[4 * w + 2] << 8) | (uint32_t)d[4 * w + 3];
            if (record[w] != word) {
                ok = 0;
            }
        }
        if (record[8] != (uint32_t)matched) {
            ok = 0;
        }
    }
    pqsb_zeroize(d, sizeof d);
    if (!ok) {
        return PQSB_ERR_GPU;
    }
    return PQSB_OK;
}

static int hit_listed(const uint32_t *hits, uint32_t n_hits, uint64_t counter) {
    uint32_t i;
    for (i = 0; i < n_hits; i++) {
        if ((((uint64_t)hits[2 * i] << 32) | hits[2 * i + 1]) == counter) {
            return 1;
        }
    }
    return 0;
}

PQSB_API int pqsb_gpu_selftest_expect(uint64_t start, uint32_t count, const uint32_t *hits,
                                      uint32_t n_hits) {
    uint8_t d[32];
    uint32_t expected = 0;
    uint32_t i;
    int ok = 1;

    if (!searching() || !g_session.selftest) {
        return PQSB_ERR_STATE;
    }
    if (count == 0 || count > PQSB_GPU_EXPECT_MAX || start > UINT64_MAX - count ||
        (hits == NULL && n_hits != 0)) {
        return PQSB_ERR_PARAM;
    }
    for (i = 0; ok && i < count; i++) {
        int matched = position1(start + i, d);
        if (matched < 0) {
            session_wipe();
            return matched;
        }
        if (matched) {
            expected++;
            ok = hit_listed(hits, n_hits, start + i);
        }
    }
    /* Every expected counter is listed, and the list has no other entry. */
    if (!ok || expected != n_hits) {
        return PQSB_ERR_GPU;
    }
    return PQSB_OK;
}

/*
 * One nonce, end to end: derive it, decide, build the witness and run the
 * release checks. On a hit only the finished spend is kept: the scalars,
 * the search tables and the nonce key are wiped at once.
 */
static int try_counter(uint64_t counter) {
    const secp256k1_context *ctx = context();
    pqsb_candidate candidate;
    uint8_t nonce[PQSB_NONCE_LEN];
    int rc;

    if (ctx == NULL) {
        return PQSB_ERR_RANDOM;
    }
    rc = pqsb_nonce_derive(g_session.nonce_key, counter, nonce);
    if (rc != PQSB_OK) {
        return rc;
    }
    rc = pqsb_search_try(&g_session.search, nonce, &candidate);
    if (rc != 1) {
        return rc;
    }
    rc = pqsb_search_build_spend(ctx, &g_session.search, &candidate, &g_session.spend);
    pqsb_zeroize(&candidate, sizeof candidate);
    if (rc == PQSB_ERR_PARAM) {
        /* A derived key was the point at infinity (SPEC.md 6.2 step 5): keep searching. */
        return 0;
    }
    if (rc == PQSB_OK) {
        rc = pqsb_release_check(ctx, &g_session.spend, g_session.script_pubkey);
    }
    if (rc != PQSB_OK) {
        return rc;
    }

    g_session.tries = g_session.search.stats.tries;
    pqsb_search_free(&g_session.search);
    pqsb_keys_wipe(&g_session.keys);
    pqsb_zeroize(g_session.nonce_key, sizeof g_session.nonce_key);
    g_session.phase = PHASE_FOUND;
    return 1;
}

PQSB_API int pqsb_spend_search(uint32_t count) {
    uint32_t i;
    if (!spending()) {
        return PQSB_ERR_STATE;
    }
    for (i = 0; i < count; i++) {
        int rc = try_counter(g_session.next_counter);
        g_session.next_counter++;
        if (rc < 0) {
            session_wipe();
            return rc;
        }
        if (rc == 1) {
            return 1;
        }
    }
    return 0;
}

PQSB_API int pqsb_spend_check(uint64_t counter) {
    int rc;
    if (!spending()) {
        return PQSB_ERR_STATE;
    }
    /* Probe counters are never candidates. */
    if (counter >= PQSB_GPU_PROBE_BASE) {
        return PQSB_ERR_PARAM;
    }
    rc = try_counter(counter);
    if (rc < 0) {
        session_wipe();
        return rc;
    }
    if (rc == PQSB_SEARCH_MISS) {
        return PQSB_GPU_MISMATCH;
    }
    return rc;
}

PQSB_API uint64_t pqsb_spend_tries(void) {
    if (g_session.phase == PHASE_SEARCHING) {
        return g_session.search.stats.tries;
    }
    return g_session.tries;
}

PQSB_API int pqsb_spend_result(uint8_t *tx, uint32_t tx_cap, uint32_t *tx_len, uint8_t *txid,
                               uint32_t *weight) {
    pqsb_item items[PQSB_WITNESS_ITEMS];
    uint8_t internal[PQSB_TXID_LEN];
    size_t n;
    size_t len = 0;
    unsigned i;

    if (g_session.phase != PHASE_FOUND) {
        return PQSB_ERR_STATE;
    }
    if (tx == NULL || tx_len == NULL || txid == NULL || weight == NULL) {
        return PQSB_ERR_PARAM;
    }
    n = pqsb_spend_items(&g_session.spend, items);
    if (pqsb_tx_serialize(&g_session.spend.tx, items, n, tx, tx_cap, &len) != PQSB_OK ||
        pqsb_tx_txid(&g_session.spend.tx, internal) != PQSB_OK ||
        pqsb_tx_weight(&g_session.spend.tx, items, n, weight) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    for (i = 0; i < PQSB_TXID_LEN; i++) {
        txid[i] = internal[PQSB_TXID_LEN - 1 - i];
    }
    *tx_len = (uint32_t)len;
    return PQSB_OK;
}

PQSB_API void pqsb_spend_end(void) {
    session_wipe();
}
