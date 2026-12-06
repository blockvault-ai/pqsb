/*
 * Test-only command line driver for the regtest harness (tools/regtest.sh).
 * It uses nothing but the public API of pqsb.h, exactly as the worker does.
 * Never use it with real keys: the vault key is passed on the command line.
 *
 *   pqsb_tool lock  <key_hex> <level>
 *   pqsb_tool spend <key_hex> <level> <prev_txid> <vout> <value> <dest_spk_hex> <dest_value>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqsb.h"

#define BATCH 65536u
#define MAX_BATCHES ((uint64_t)1 << 20)
#define DEST_SCRIPT_MAX 64

static uint8_t raw[PQSB_TX_MAX];

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Returns the decoded length, or 0 on error. */
static size_t hex_decode(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex);
    size_t i;
    if (n % 2 != 0 || n / 2 > cap) {
        return 0;
    }
    for (i = 0; i < n / 2; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2;
}

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    size_t i;
    printf("%s ", label);
    for (i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

static int cmd_lock(const uint8_t *key, uint32_t level) {
    uint8_t spk[PQSB_SCRIPT_PUBKEY_LEN];
    int rc = pqsb_vault_script_pubkey(key, level, PQSB_NETWORK_TEST, spk);
    if (rc != PQSB_OK) {
        return rc;
    }
    print_hex("spk", spk, sizeof spk);
    return PQSB_OK;
}

static int cmd_spend(const uint8_t *key, uint32_t level, char **argv) {
    uint8_t prev_txid[PQSB_TXID_LEN];
    uint8_t txid[PQSB_TXID_LEN];
    uint8_t outputs[9 + DEST_SCRIPT_MAX];
    uint64_t prev_value = strtoull(argv[2], NULL, 10);
    uint64_t dest_value = strtoull(argv[4], NULL, 10);
    uint32_t prev_vout = (uint32_t)strtoul(argv[1], NULL, 10);
    uint32_t tx_len = 0;
    uint32_t weight = 0;
    uint64_t batch;
    size_t script_len;
    unsigned i;
    int rc;

    script_len = hex_decode(argv[3], outputs + 9, DEST_SCRIPT_MAX);
    if (hex_decode(argv[0], prev_txid, sizeof prev_txid) != sizeof prev_txid || script_len == 0 ||
        dest_value >= prev_value) {
        return PQSB_ERR_PARAM;
    }
    for (i = 0; i < 8; i++) {
        outputs[i] = (uint8_t)(dest_value >> (8 * i));
    }
    outputs[8] = (uint8_t)script_len;

    rc = pqsb_spend_begin(key, level, PQSB_NETWORK_TEST, prev_txid, prev_vout, prev_value, outputs,
                          (uint32_t)(9 + script_len), prev_value - dest_value);
    for (batch = 0; rc == 0 && batch < MAX_BATCHES; batch++) {
        rc = pqsb_spend_search(BATCH);
    }
    if (rc != 1) {
        pqsb_spend_end();
        if (rc == 0) {
            return PQSB_ERR_INTERNAL;
        }
        return rc;
    }
    rc = pqsb_spend_result(raw, sizeof raw, &tx_len, txid, &weight);
    if (rc == PQSB_OK) {
        print_hex("tx", raw, tx_len);
        print_hex("txid", txid, sizeof txid);
        printf("tries %llu\n", (unsigned long long)pqsb_spend_tries());
        printf("weight %u\n", weight);
    }
    pqsb_spend_end();
    return rc;
}

int main(int argc, char **argv) {
    uint8_t key[PQSB_VAULT_KEY_LEN];
    uint32_t level;
    int rc = PQSB_ERR_PARAM;

    if (argc < 4 || hex_decode(argv[2], key, sizeof key) != sizeof key) {
        fprintf(stderr, "usage: pqsb_tool lock|spend <key_hex> <level> ...\n");
        return 2;
    }
    level = (uint32_t)strtoul(argv[3], NULL, 10);
    if (strcmp(argv[1], "lock") == 0) {
        rc = cmd_lock(key, level);
    } else if (strcmp(argv[1], "spend") == 0 && argc == 9) {
        rc = cmd_spend(key, level, argv + 4);
    }
    if (rc != PQSB_OK) {
        fprintf(stderr, "pqsb_tool: failed (%d)\n", rc);
        return 1;
    }
    return 0;
}
