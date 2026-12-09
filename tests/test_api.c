/*
 * The public API of pqsb.h, as the worker uses it: validation refusals,
 * the session state machine, and a full level-64 spend through both the
 * CPU path and the candidate-check path.
 */
#include <stdio.h>
#include <string.h>

#include <secp256k1.h>

#include "hash.h"
#include "keys.h"
#include "pqsb.h"
#include "script.h"
#include "spendcheck.h"
#include "test.h"
#include "tx.h"
#include "txparse.h"

#define PREV_VALUE 100000u
#define PAY_VALUE 98000u
#define MAX_FEE 2000u
#define BATCH 4096u
#define MAX_BATCHES 1024u
#define OUT_BUF 256
#define FUNDING_VOUT 1u
#define FUNDING_MAX 160

static uint8_t vault_key[PQSB_VAULT_KEY_LEN];
static uint8_t funding[FUNDING_MAX];
static size_t funding_len;
static uint8_t tx_a[PQSB_TX_MAX];
static uint8_t tx_b[PQSB_TX_MAX];
static tp_tx parsed;
static spendcheck_result result;

static size_t put_output(uint8_t *buf, size_t pos, uint64_t value, const uint8_t *script, size_t len) {
    unsigned i;
    for (i = 0; i < 8; i++) {
        buf[pos + i] = (uint8_t)(value >> (8 * i));
    }
    buf[pos + 8] = (uint8_t)len;
    memcpy(buf + pos + 9, script, len);
    return pos + 9 + len;
}

static size_t p2wpkh(uint8_t script[22], uint8_t fill) {
    script[0] = 0x00;
    script[1] = 0x14;
    memset(script + 2, fill, 20);
    return 22;
}

static size_t payment(uint8_t *buf, uint64_t value) {
    uint8_t script[22];
    return put_output(buf, 0, value, script, p2wpkh(script, 0x11));
}

/*
 * A legacy funding transaction: one input, a 5,000 sat output to someone
 * else, then `value` to `script` at index FUNDING_VOUT.
 */
static void make_funding(uint64_t value, const uint8_t *script, size_t script_len) {
    static const uint8_t version[4] = {0x02, 0x00, 0x00, 0x00};
    uint8_t other[22];
    size_t pos = 0;

    memcpy(funding, version, 4);
    pos = 4;
    funding[pos++] = 0x01;
    memset(funding + pos, 0xee, 32);
    pos += 32;
    memset(funding + pos, 0x00, 4);
    pos += 4;
    funding[pos++] = 0x00;
    memset(funding + pos, 0xff, 4);
    pos += 4;
    funding[pos++] = 0x02;
    pos = put_output(funding, pos, 5000, other, p2wpkh(other, 0x99));
    pos = put_output(funding, pos, value, script, script_len);
    memset(funding + pos, 0x00, 4);
    funding_len = pos + 4;
}

/* Funds the vault of this level with `value`; a level with no vault gets a dummy script. */
static void fund_vault(uint32_t level, uint64_t value) {
    uint8_t spk[PQSB_SCRIPT_PUBKEY_LEN];
    if (pqsb_vault_script_pubkey(vault_key, level, PQSB_NETWORK_TEST, spk) != PQSB_OK) {
        memset(spk, 0x44, sizeof spk);
    }
    make_funding(value, spk, sizeof spk);
}

static int begin_funded(uint32_t level, uint32_t network, uint32_t vout, const uint8_t *outs, size_t len,
                        uint64_t max_fee) {
    return pqsb_spend_begin(vault_key, level, network, funding, (uint32_t)funding_len, vout, outs,
                            (uint32_t)len, max_fee);
}

static int begin(uint32_t level, uint32_t network, uint64_t prev_value, const uint8_t *outs, size_t len,
                 uint64_t max_fee) {
    fund_vault(level, prev_value);
    return begin_funded(level, network, FUNDING_VOUT, outs, len, max_fee);
}

static void test_nonce_function(void) {
    /* sha256(bytes(range(32)) + counter.to_bytes(8, "big")), computed with Python hashlib. */
    static const char want_5[] = "b05115aff93c4771e1405ab2f62f1b28b3e123f8697a942b8d74e00af95b2b66";
    static const char want_big[] = "e680d482d9745bef688c845f708b0aee683893e83c15c1f33d31253675246f4b";
    uint8_t key[PQSB_NONCE_KEY_LEN];
    uint8_t want[32];
    uint8_t got[32];
    unsigned i;

    for (i = 0; i < sizeof key; i++) {
        key[i] = (uint8_t)i;
    }
    CHECK(tp_hex_decode(want_5, want, sizeof want) == 32);
    CHECK(pqsb_nonce_derive(key, 5, got) == PQSB_OK && memcmp(got, want, 32) == 0);
    CHECK(tp_hex_decode(want_big, want, sizeof want) == 32);
    CHECK(pqsb_nonce_derive(key, ((uint64_t)1 << 40) + 7, got) == PQSB_OK && memcmp(got, want, 32) == 0);
}

static void test_vault_and_levels(void) {
    static pqsb_vault_keys keys;
    static pqsb_script script;
    static const uint8_t zero_key[PQSB_VAULT_KEY_LEN];
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    uint8_t lengths[PQSB_H];
    uint8_t spk[PQSB_SCRIPT_PUBKEY_LEN];
    uint8_t want[PQSB_SCRIPT_PUBKEY_LEN];
    uint8_t other[PQSB_SCRIPT_PUBKEY_LEN];

    /* Regtest-only levels are refused on mainnet by the core, not only by the UI. */
    CHECK(pqsb_vault_script_pubkey(vault_key, 64, PQSB_NETWORK_MAINNET, spk) == PQSB_ERR_LEVEL);
    CHECK(pqsb_vault_script_pubkey(vault_key, 72, PQSB_NETWORK_MAINNET, spk) == PQSB_ERR_LEVEL);
    CHECK(pqsb_vault_script_pubkey(vault_key, 81, PQSB_NETWORK_TEST, spk) == PQSB_ERR_LEVEL);
    CHECK(pqsb_vault_script_pubkey(vault_key, 80, 2, spk) == PQSB_ERR_LEVEL);
    CHECK(pqsb_vault_script_pubkey(zero_key, 80, PQSB_NETWORK_MAINNET, spk) == PQSB_ERR_PARAM);
    CHECK(pqsb_vault_script_pubkey(NULL, 80, PQSB_NETWORK_MAINNET, spk) == PQSB_ERR_PARAM);

    /* The address is the P2WSH of the script built from the derived keys. */
    CHECK(pqsb_vault_script_pubkey(vault_key, 80, PQSB_NETWORK_MAINNET, spk) == PQSB_OK);
    CHECK(pqsb_keys_derive(ctx, vault_key, 80, &keys) == PQSB_OK);
    CHECK(pqsb_level_lengths(80, lengths) == PQSB_OK);
    CHECK(pqsb_script_build(keys.commitment, lengths, keys.p_ord, &script) == PQSB_OK);
    CHECK(pqsb_script_pubkey(&script, want) == PQSB_OK);
    CHECK(memcmp(spk, want, sizeof spk) == 0);

    /* Each level is a different vault. */
    CHECK(pqsb_vault_script_pubkey(vault_key, 88, PQSB_NETWORK_MAINNET, other) == PQSB_OK);
    CHECK(memcmp(spk, other, sizeof spk) != 0);

    pqsb_keys_wipe(&keys);
    secp256k1_context_destroy(ctx);
}

static void test_estimate(void) {
    uint8_t outs[OUT_BUF];
    uint8_t script[34];
    uint32_t weight = 0;
    size_t len = payment(outs, PAY_VALUE);

    /*
     * One P2WPKH payment plus the nonce output at D1 = 55: 125 bytes outside the witness, and a
     * witness of 4,388 (count, signature of 72, three tags, eight positions, script of 2,686).
     * Upstream's 1,180 vB is this spend without the 43-byte nonce output. +1 WU per level below.
     */
    CHECK(pqsb_estimate_spend(88, outs, (uint32_t)len, &weight) == PQSB_OK && weight == 4888);
    CHECK(pqsb_estimate_spend(80, outs, (uint32_t)len, &weight) == PQSB_OK && weight == 4889);
    CHECK(pqsb_estimate_spend(72, outs, (uint32_t)len, &weight) == PQSB_OK && weight == 4890);
    CHECK(pqsb_estimate_spend(64, outs, (uint32_t)len, &weight) == PQSB_OK && weight == 4891);

    /* A P2TR payment is 12 bytes longer: +48 WU. A P2WPKH change adds 31 bytes: +124 WU. */
    script[0] = 0x51;
    script[1] = 0x20;
    memset(script + 2, 0x22, 32);
    len = put_output(outs, 0, PAY_VALUE, script, 34);
    CHECK(pqsb_estimate_spend(80, outs, (uint32_t)len, &weight) == PQSB_OK && weight == 4889 + 48);
    len = put_output(outs, len, 1000, script, p2wpkh(script, 0x33));
    CHECK(pqsb_estimate_spend(80, outs, (uint32_t)len, &weight) == PQSB_OK && weight == 4889 + 48 + 124);

    CHECK(pqsb_estimate_spend(80, outs, 0, &weight) == PQSB_ERR_OUTPUT);
    CHECK(pqsb_estimate_spend(79, outs, (uint32_t)len, &weight) == PQSB_ERR_LEVEL);
}

static void test_begin_refusals(void) {
    uint8_t outs[OUT_BUF];
    uint8_t script[64];
    uint8_t own[PQSB_SCRIPT_PUBKEY_LEN];
    size_t len;
    unsigned i;

    /* Fee range: the largest size at level 64 is 1,104 vB. */
    len = payment(outs, PREV_VALUE - 1103);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, MAX_FEE) == PQSB_ERR_FEE);
    len = payment(outs, PREV_VALUE);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, MAX_FEE) == PQSB_ERR_FEE);
    len = payment(outs, PREV_VALUE + 1);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, MAX_FEE) == PQSB_ERR_FEE);
    len = payment(outs, PAY_VALUE);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, MAX_FEE - 1) == PQSB_ERR_FEE);
    CHECK(begin(64, PQSB_NETWORK_TEST, 0, outs, len, MAX_FEE) == PQSB_ERR_FEE);

    /* A missing change output shows up as an absurd fee: above 2,000 sat/vB. */
    len = payment(outs, 1000);
    CHECK(begin(64, PQSB_NETWORK_TEST, 5000000, outs, len, 5000000) == PQSB_ERR_FEE);

    /* Outputs: dust, non-standard, a second OP_RETURN, too many, malformed. */
    len = payment(outs, 293);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, PREV_VALUE) == PQSB_ERR_OUTPUT);
    memset(script, 0x51, sizeof script);
    len = put_output(outs, 0, PAY_VALUE, script, 5);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, MAX_FEE) == PQSB_ERR_OUTPUT);
    script[0] = 0x6a;
    script[1] = 0x20;
    len = put_output(outs, 0, 0, script, 34);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, PREV_VALUE) == PQSB_ERR_OUTPUT);
    len = 0;
    for (i = 0; i < 4; i++) {
        len = put_output(outs, len, 20000, script, p2wpkh(script, (uint8_t)(0x40 + i)));
    }
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, PREV_VALUE) == PQSB_ERR_OUTPUT);
    len = payment(outs, PAY_VALUE);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len - 1, MAX_FEE) == PQSB_ERR_OUTPUT);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len + 3, MAX_FEE) == PQSB_ERR_OUTPUT);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, 0, MAX_FEE) == PQSB_ERR_OUTPUT);

    /* Change back into the vault being spent. */
    CHECK(pqsb_vault_script_pubkey(vault_key, 64, PQSB_NETWORK_TEST, own) == PQSB_OK);
    len = put_output(outs, 0, PAY_VALUE, own, sizeof own);
    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, MAX_FEE) == PQSB_ERR_OUTPUT);

    /* Levels and keys. */
    len = payment(outs, PAY_VALUE);
    CHECK(begin(64, PQSB_NETWORK_MAINNET, PREV_VALUE, outs, len, MAX_FEE) == PQSB_ERR_LEVEL);
    CHECK(pqsb_spend_begin(NULL, 64, PQSB_NETWORK_TEST, funding, (uint32_t)funding_len, FUNDING_VOUT, outs,
                           (uint32_t)len, MAX_FEE) == PQSB_ERR_PARAM);

    /*
     * Funding: the value signed is read from the funding transaction, and
     * the output spent must be this vault.
     */
    fund_vault(64, PREV_VALUE);
    len = payment(outs, 3000);
    CHECK(begin_funded(64, PQSB_NETWORK_TEST, 0, outs, len, MAX_FEE) == PQSB_ERR_FUNDING);
    len = payment(outs, PAY_VALUE);
    CHECK(begin_funded(64, PQSB_NETWORK_TEST, 2, outs, len, MAX_FEE) == PQSB_ERR_FUNDING);
    funding_len -= 1;
    CHECK(begin_funded(64, PQSB_NETWORK_TEST, FUNDING_VOUT, outs, len, MAX_FEE) == PQSB_ERR_FUNDING);
    funding_len += 2;
    CHECK(begin_funded(64, PQSB_NETWORK_TEST, FUNDING_VOUT, outs, len, MAX_FEE) == PQSB_ERR_FUNDING);
    CHECK(pqsb_spend_begin(vault_key, 64, PQSB_NETWORK_TEST, NULL, 0, FUNDING_VOUT, outs, (uint32_t)len,
                           MAX_FEE) == PQSB_ERR_FUNDING);
    /* The vault of another level of the same key is another vault. */
    fund_vault(72, PREV_VALUE);
    CHECK(begin_funded(64, PQSB_NETWORK_TEST, FUNDING_VOUT, outs, len, MAX_FEE) == PQSB_ERR_FUNDING);

    /* No refusal left a session behind. */
    CHECK(pqsb_spend_search(1) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_check(0) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_tries() == 0);
}

static void test_state_machine(void) {
    uint8_t outs[OUT_BUF];
    uint8_t txid[PQSB_TXID_LEN];
    uint32_t tx_len = 0;
    uint32_t weight = 0;
    size_t len = payment(outs, PAY_VALUE);

    CHECK(pqsb_spend_result(tx_a, sizeof tx_a, &tx_len, txid, &weight) == PQSB_ERR_STATE);

    /* Mainnet at the default level starts; a second begin is refused until end. */
    CHECK(begin(80, PQSB_NETWORK_MAINNET, PREV_VALUE, outs, len, MAX_FEE) == PQSB_OK);
    CHECK(begin(80, PQSB_NETWORK_MAINNET, PREV_VALUE, outs, len, MAX_FEE) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_search(16) == 0);
    CHECK(pqsb_spend_tries() == 16);
    CHECK(pqsb_spend_result(tx_a, sizeof tx_a, &tx_len, txid, &weight) == PQSB_ERR_STATE);
    pqsb_spend_end();
    CHECK(pqsb_spend_search(1) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_tries() == 0);
    pqsb_spend_end();
}

/* Runs one level-64 spend to a hit and returns the transaction length, or 0. */
static uint32_t run_spend(int through_check, uint8_t *tx, uint8_t txid[PQSB_TXID_LEN], uint32_t *weight) {
    uint8_t outs[OUT_BUF];
    size_t len = payment(outs, PAY_VALUE);
    uint32_t tx_len = 0;
    uint64_t counter = 0;
    unsigned batch;
    int rc = 0;

    CHECK(begin(64, PQSB_NETWORK_TEST, PREV_VALUE, outs, len, MAX_FEE) == PQSB_OK);
    for (batch = 0; batch < MAX_BATCHES && rc == 0; batch++) {
        if (!through_check) {
            rc = pqsb_spend_search(BATCH);
            continue;
        }
        /* Every counter is offered, so most are reported as not matching position 1. */
        while (rc == 0 && counter < (uint64_t)(batch + 1) * BATCH) {
            rc = pqsb_spend_check(counter);
            if (rc == PQSB_GPU_MISMATCH) {
                rc = 0;
            }
            counter++;
        }
    }
    CHECK(rc == 1);
    if (rc != 1) {
        pqsb_spend_end();
        return 0;
    }

    /* After a hit the search is closed: the first accepted spend is the one released. */
    CHECK(pqsb_spend_search(1) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_check(0) == PQSB_ERR_STATE);
    CHECK(pqsb_spend_tries() > 0);
    CHECK(pqsb_spend_result(tx, 100, &tx_len, txid, weight) == PQSB_ERR_INTERNAL);
    CHECK(pqsb_spend_result(tx, PQSB_TX_MAX, &tx_len, txid, weight) == PQSB_OK);
    return tx_len;
}

static void check_spend_bytes(const uint8_t *tx, uint32_t tx_len, const uint8_t txid[PQSB_TXID_LEN],
                              uint32_t weight) {
    uint8_t lengths[PQSB_H];
    uint8_t own[PQSB_SCRIPT_PUBKEY_LEN];
    uint8_t spk[PQSB_SCRIPT_PUBKEY_LEN];
    uint8_t internal[PQSB_TXID_LEN];
    uint8_t outs[OUT_BUF];
    uint32_t bound = 0;
    size_t len = payment(outs, PAY_VALUE);
    unsigned i;

    CHECK(tp_parse(tx, tx_len, &parsed));
    CHECK(pqsb_level_lengths(64, lengths) == PQSB_OK);
    CHECK(spendcheck_run(&parsed, PREV_VALUE, lengths, &result) == 4 * PQSB_H + 1);

    /* It spends the vault of this key, pays what was asked, and ends with the nonce output. */
    CHECK(pqsb_vault_script_pubkey(vault_key, 64, PQSB_NETWORK_TEST, own) == PQSB_OK);
    CHECK(pqsb_script_pubkey(&result.script, spk) == PQSB_OK && memcmp(own, spk, sizeof own) == 0);
    CHECK(parsed.version == 2 && parsed.locktime == 0 && parsed.in[0].sequence == 0xfffffffdu);
    CHECK(parsed.in[0].vout == FUNDING_VOUT);
    CHECK(pqsb_sha256d(funding, funding_len, internal) == PQSB_OK);
    CHECK(memcmp(parsed.in[0].txid, internal, PQSB_TXID_LEN) == 0);
    CHECK(parsed.n_out == 2 && parsed.out[0].value == PAY_VALUE);
    CHECK(parsed.out[0].script.len == 22 && memcmp(parsed.out[0].script.data, outs + 9, 22) == 0);
    CHECK(parsed.out[1].value == 0 && parsed.out[1].script.len == PQSB_NONCE_SCRIPT_LEN);
    CHECK(parsed.out[1].script.data[0] == 0x6a && parsed.out[1].script.data[1] == PQSB_NONCE_LEN);

    CHECK(pqsb_tx_txid(&result.tx, internal) == PQSB_OK);
    for (i = 0; i < PQSB_TXID_LEN; i++) {
        CHECK(txid[i] == internal[PQSB_TXID_LEN - 1 - i]);
    }

    /* The estimate is an upper bound, and a tight one. */
    CHECK(pqsb_estimate_spend(64, outs, (uint32_t)len, &bound) == PQSB_OK);
    CHECK(weight <= bound && weight + 16 > bound);
}

static void test_full_spend(void) {
    uint8_t txid_a[PQSB_TXID_LEN];
    uint8_t txid_b[PQSB_TXID_LEN];
    uint8_t again[PQSB_TXID_LEN];
    uint32_t weight_a = 0;
    uint32_t weight_b = 0;
    uint32_t weight_again = 0;
    uint32_t len_again = 0;
    uint32_t len_a;
    uint32_t len_b;

    len_a = run_spend(0, tx_a, txid_a, &weight_a);
    CHECK(len_a > 0);
    if (len_a == 0) {
        return;
    }
    check_spend_bytes(tx_a, len_a, txid_a, weight_a);
    printf("api level 64 (cpu path): %llu tries, %u bytes, weight %u\n",
           (unsigned long long)pqsb_spend_tries(), len_a, weight_a);

    /* The result can be read again, byte for byte, until the session ends. */
    CHECK(pqsb_spend_result(tx_b, PQSB_TX_MAX, &len_again, again, &weight_again) == PQSB_OK);
    CHECK(len_again == len_a && memcmp(tx_a, tx_b, len_a) == 0 && memcmp(txid_a, again, sizeof again) == 0);
    pqsb_spend_end();
    CHECK(pqsb_spend_result(tx_b, PQSB_TX_MAX, &len_again, again, &weight_again) == PQSB_ERR_STATE);

    len_b = run_spend(1, tx_b, txid_b, &weight_b);
    CHECK(len_b > 0);
    if (len_b == 0) {
        return;
    }
    check_spend_bytes(tx_b, len_b, txid_b, weight_b);
    printf("api level 64 (check path): %llu tries, %u bytes, weight %u\n",
           (unsigned long long)pqsb_spend_tries(), len_b, weight_b);
    pqsb_spend_end();

    /* Same request, new random nonce key: a different nonce and a different spend. */
    CHECK(memcmp(txid_a, txid_b, sizeof txid_a) != 0);
}

void test_api(void) {
    unsigned i;
    for (i = 0; i < sizeof vault_key; i++) {
        vault_key[i] = (uint8_t)(0x5a ^ (i * 7));
    }
    CHECK(pqsb_selftest() == PQSB_OK);
    test_nonce_function();
    test_vault_and_levels();
    test_estimate();
    test_begin_refusals();
    test_state_machine();
    test_full_spend();
}
