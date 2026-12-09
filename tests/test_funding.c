/*
 * Funding transaction reader (src/funding.c) on public mainnet data: the
 * funding and the spend of the 88-bit vector (SPEC.md 10), plus every
 * truncation and a few malformations.
 */
#include <string.h>

#include "funding.h"
#include "pqsb.h"
#include "test.h"
#include "txparse.h"
#include "vectors.h"

#define FUNDING_VOUT 11u
#define FUNDING_VALUE 31614u
#define SPEND_VALUE 29494u

static uint8_t raw[8192];
static uint8_t copy[8192];

static int txid_is(const uint8_t internal[32], const char *display_hex) {
    uint8_t want[32];
    unsigned i;
    if (tp_hex_decode(display_hex, want, sizeof want) != 32) {
        return 0;
    }
    for (i = 0; i < 32; i++) {
        if (internal[i] != want[31 - i]) {
            return 0;
        }
    }
    return 1;
}

static void test_mainnet_funding(void) {
    static const char spk_hex[] = "0020942af49d0c8f80746b640b893213252c7104a29b10c9ae4d9012f2c73d9b7e52";
    pqsb_funding_output out;
    uint8_t spk[34];
    size_t len = tp_hex_decode(PINS88_FUNDING_HEX, raw, sizeof raw);
    size_t cut;

    CHECK(len > 0 && tp_hex_decode(spk_hex, spk, sizeof spk) == sizeof spk);
    CHECK(pqsb_funding_read(raw, len, FUNDING_VOUT, &out) == PQSB_OK);
    CHECK(txid_is(out.txid, "0f48e4ae9a71dc1848fe33c69057a09d33b640bb22e38e91bcf74565cc14266a"));
    CHECK(out.value == FUNDING_VALUE);
    CHECK(out.script_len == sizeof spk && memcmp(out.script, spk, sizeof spk) == 0);

    /* 17 outputs: the last index is 16. */
    CHECK(pqsb_funding_read(raw, len, 16, &out) == PQSB_OK);
    CHECK(pqsb_funding_read(raw, len, 17, &out) == PQSB_ERR_FUNDING);
    CHECK(out.script == NULL && out.value == 0);

    /* No prefix of a transaction is a transaction, and nothing may follow it. */
    for (cut = 0; cut < len; cut++) {
        memcpy(copy, raw, cut);
        CHECK(pqsb_funding_read(copy, cut, FUNDING_VOUT, &out) == PQSB_ERR_FUNDING);
    }
    memcpy(copy, raw, len);
    copy[len] = 0x00;
    CHECK(pqsb_funding_read(copy, len + 1, FUNDING_VOUT, &out) == PQSB_ERR_FUNDING);
    CHECK(pqsb_funding_read(NULL, 0, 0, &out) == PQSB_ERR_FUNDING);
}

/* The spend itself is a segwit transaction with a 51-item witness. */
static void test_mainnet_spend_as_parent(void) {
    pqsb_funding_output out;
    size_t len = tp_hex_decode(PINS88_SPEND_HEX, raw, sizeof raw);

    CHECK(len > 0);
    CHECK(pqsb_funding_read(raw, len, 0, &out) == PQSB_OK);
    CHECK(txid_is(out.txid, "fa160ab0659890d7d6945f63fd84448b074f1592d476b4fed931254778cd57b4"));
    CHECK(out.value == SPEND_VALUE && out.script_len == 22);
    CHECK(pqsb_funding_read(raw, len, 1, &out) == PQSB_ERR_FUNDING);

    /* A segwit flag other than 0x01 is not a transaction. */
    memcpy(copy, raw, len);
    copy[5] = 0x02;
    CHECK(pqsb_funding_read(copy, len, 0, &out) == PQSB_ERR_FUNDING);
}

static void test_malformed(void) {
    /* version, 1 input, empty scriptSig, 1 output of 1,000 sat to a 1-byte script, locktime. */
    static const uint8_t minimal[] = {
        0x01, 0x00, 0x00, 0x00, 0x01,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0x01, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x51,
        0x00, 0x00, 0x00, 0x00,
    };
    pqsb_funding_output out;
    uint8_t tx[sizeof minimal + 8];

    CHECK(pqsb_funding_read(minimal, sizeof minimal, 0, &out) == PQSB_OK);
    CHECK(out.value == 1000 && out.script_len == 1 && out.script[0] == 0x51);

    /* Zero inputs. */
    memcpy(tx, minimal, sizeof minimal);
    tx[4] = 0x00;
    CHECK(pqsb_funding_read(tx, sizeof minimal, 0, &out) == PQSB_ERR_FUNDING);

    /* An output count far beyond the data. */
    memcpy(tx, minimal, sizeof minimal);
    tx[46] = 0xfc;
    CHECK(pqsb_funding_read(tx, sizeof minimal, 0, &out) == PQSB_ERR_FUNDING);

    /* A script length beyond the data. */
    memcpy(tx, minimal, sizeof minimal);
    tx[55] = 0x40;
    CHECK(pqsb_funding_read(tx, sizeof minimal, 0, &out) == PQSB_ERR_FUNDING);

    /* Non-canonical CompactSize for the input count: fd 01 00. */
    memcpy(tx, minimal, 4);
    tx[4] = 0xfd;
    tx[5] = 0x01;
    tx[6] = 0x00;
    memcpy(tx + 7, minimal + 5, sizeof minimal - 5);
    CHECK(pqsb_funding_read(tx, sizeof minimal + 2, 0, &out) == PQSB_ERR_FUNDING);
}

void test_funding(void) {
    test_mainnet_funding();
    test_mainnet_spend_as_parent();
    test_malformed();
}
