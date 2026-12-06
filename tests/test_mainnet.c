/*
 * Mainnet vector: the public 88-bit PQSB-segwit spend (SPEC.md 10).
 * Uses chain data only. Checks that our script builder, BIP143 digests and
 * the ECDSA relations of SPEC.md 5.2 reproduce a spend accepted by Bitcoin.
 */
#include <stdio.h>
#include <string.h>

#include <secp256k1.h>

#include "script.h"
#include "spendcheck.h"
#include "test.h"
#include "tx.h"
#include "txparse.h"
#include "vectors.h"
#include "verify.h"

#define VOUT_FUNDING 11u

static uint8_t spend_raw[8192];
static uint8_t funding_raw[2048];
static tp_tx spend;
static tp_tx funding;
static spendcheck_result result;

void test_mainnet_pins88(void) {
    size_t spend_len = tp_hex_decode(PINS88_SPEND_HEX, spend_raw, sizeof spend_raw);
    size_t funding_len = tp_hex_decode(PINS88_FUNDING_HEX, funding_raw, sizeof funding_raw);
    uint8_t lengths[PQSB_H];
    uint8_t spk[34];
    uint8_t z9[32];
    unsigned checks;

    CHECK(spend_len > 0 && tp_parse(spend_raw, spend_len, &spend));
    CHECK(funding_len > 0 && tp_parse(funding_raw, funding_len, &funding));
    CHECK(pqsb_level_lengths(88, lengths) == 0);

    /* 1 + 3. Script rebuilt byte for byte; BIP143 digests satisfy all 37 ECDSA checks. */
    checks = spendcheck_run(&spend, funding.out[VOUT_FUNDING].value, lengths, &result);
    CHECK(checks == 4 * PQSB_H + 1);

    /* 2. Its P2WSH hash is the funded output. */
    CHECK(pqsb_script_pubkey(&result.script, spk) == 0);
    CHECK(funding.out[VOUT_FUNDING].script.len == 34 && memcmp(spk, funding.out[VOUT_FUNDING].script.data, 34) == 0);
    printf("mainnet pins88: script %zu B / %u ops rebuilt, P2WSH matches funding, %u ECDSA checks\n",
           result.script.len, result.script.ops, checks);

    /* 5. Our interpreter accepts the consensus-valid spend. */
    {
        pqsb_item items[64];
        size_t i;
        secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        for (i = 0; i < spend.in[0].n_wit; i++) {
            items[i].data = spend.in[0].wit[i].data;
            items[i].len = spend.in[0].wit[i].len;
        }
        CHECK(pqsb_verify_spend(ctx, &result.tx, items, spend.in[0].n_wit,
                                funding.out[VOUT_FUNDING].script.data) == 0);
        result.tx.out[0].value -= 1;
        CHECK(pqsb_verify_spend(ctx, &result.tx, items, spend.in[0].n_wit,
                                funding.out[VOUT_FUNDING].script.data) != 0);
        result.tx.out[0].value += 1;
        secp256k1_context_destroy(ctx);
    }

    /* 4. One satoshi less breaks the ordinary signature. */
    result.tx.out[0].value -= 1;
    CHECK(pqsb_tx_context_digest(&result.tx, &result.script, PQSB_H, z9) == 0);
    CHECK(!spendcheck_verify_sig(spend.in[0].wit[0], result.ordinary_pubkey, PQSB_PUBKEY_LEN, z9));
}
