/*
 * Test-only command line driver for the regtest harness (tools/regtest.sh).
 * It is not part of the worker and must never be used with real keys:
 * the vault key is passed on the command line.
 *
 *   pqsb_tool lock  <ikm_hex> <level>
 *   pqsb_tool spend <ikm_hex> <level> <prev_txid> <vout> <value> <dest_spk_hex> <dest_value>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <secp256k1.h>

#include "keys.h"
#include "pqsb.h"
#include "script.h"
#include "search.h"
#include "tx.h"
#include "verify.h"

#define MAX_TRIES ((uint64_t)1 << 36)

static pqsb_vault_keys keys;
static pqsb_search search;
static pqsb_spend spend;
static uint8_t raw[8192];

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

static int random_bytes(uint8_t *out, size_t len) {
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got = 0;
    if (f != NULL) {
        got = fread(out, 1, len, f);
        fclose(f);
    }
    return got == len;
}

static int cmd_lock(const secp256k1_context *ctx, const uint8_t ikm[32], unsigned level) {
    static pqsb_script script;
    uint8_t lengths[PQSB_H];
    uint8_t spk[34];
    if (pqsb_keys_derive(ctx, ikm, level, &keys) != PQSB_OK ||
        pqsb_level_lengths(level, lengths) != PQSB_OK ||
        pqsb_script_build(keys.commitment, lengths, keys.p_ord, &script) != PQSB_OK ||
        pqsb_script_pubkey(&script, spk) != PQSB_OK) {
        return 1;
    }
    print_hex("script", script.bytes, script.len);
    print_hex("spk", spk, sizeof spk);
    return 0;
}

static int cmd_spend(const secp256k1_context *ctx, const uint8_t ikm[32], unsigned level, char **argv) {
    pqsb_item items[PQSB_WITNESS_ITEMS];
    pqsb_candidate cand;
    pqsb_tx tx;
    uint8_t txid_display[32];
    uint8_t zero_nonce[PQSB_NONCE_LEN] = {0};
    uint8_t base[PQSB_NONCE_LEN];
    uint8_t nonce[PQSB_NONCE_LEN];
    uint8_t spk[34];
    uint8_t txid[32];
    size_t n_items;
    size_t raw_len = 0;
    uint64_t counter;
    unsigned i;
    int found = 0;

    memset(&tx, 0, sizeof tx);
    tx.version = 2;
    tx.sequence = 0xfffffffdu;
    if (hex_decode(argv[0], txid_display, 32) != 32) {
        return 1;
    }
    for (i = 0; i < 32; i++) {
        tx.prev_txid[i] = txid_display[31 - i];
    }
    tx.prev_vout = (uint32_t)strtoul(argv[1], NULL, 10);
    tx.prev_value = strtoull(argv[2], NULL, 10);
    tx.n_out = 2;
    tx.out[0].script_len = hex_decode(argv[3], tx.out[0].script, PQSB_OUT_SCRIPT_MAX);
    tx.out[0].value = strtoull(argv[4], NULL, 10);
    if (tx.out[0].script_len == 0 || tx.out[0].value >= tx.prev_value) {
        return 1;
    }
    pqsb_tx_set_nonce_output(&tx, 1, zero_nonce);

    if (pqsb_keys_derive(ctx, ikm, level, &keys) != PQSB_OK ||
        pqsb_search_init(&search, &keys, &tx) != PQSB_OK || !random_bytes(base, sizeof base)) {
        return 1;
    }
    for (counter = 0; counter < MAX_TRIES && !found; counter++) {
        int rc;
        memcpy(nonce, base, sizeof nonce);
        for (i = 0; i < 8; i++) {
            nonce[PQSB_NONCE_LEN - 1 - i] ^= (uint8_t)(counter >> (8 * i));
        }
        rc = pqsb_search_try(&search, nonce, &cand);
        if (rc < 0) {
            return 1;
        }
        if (rc == 1 && pqsb_search_build_spend(ctx, &search, &cand, &spend) == PQSB_OK) {
            found = 1;
        }
    }
    if (!found) {
        return 1;
    }

    /* Never print a spend our own interpreter rejects (SPEC.md 6.5). */
    n_items = pqsb_spend_items(&spend, items);
    if (pqsb_script_pubkey(&search.script, spk) != PQSB_OK ||
        pqsb_verify_spend(ctx, &spend.tx, items, n_items, spk) != PQSB_OK ||
        pqsb_tx_serialize(&spend.tx, items, n_items, raw, sizeof raw, &raw_len) != PQSB_OK ||
        pqsb_tx_txid(&spend.tx, txid) != PQSB_OK) {
        return 1;
    }
    for (i = 0; i < 32; i++) {
        txid_display[i] = txid[31 - i];
    }
    print_hex("tx", raw, raw_len);
    print_hex("txid", txid_display, 32);
    printf("tries %llu\n", (unsigned long long)search.stats.tries);
    pqsb_search_free(&search);
    return 0;
}

int main(int argc, char **argv) {
    secp256k1_context *ctx;
    uint8_t ikm[32];
    unsigned level;
    int rc = 1;

    if (argc < 4 || hex_decode(argv[2], ikm, sizeof ikm) != sizeof ikm || pqsb_selftest() != PQSB_OK) {
        fprintf(stderr, "usage: pqsb_tool lock|spend <ikm_hex> <level> ...\n");
        return 2;
    }
    level = (unsigned)strtoul(argv[3], NULL, 10);
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (ctx == NULL) {
        return 1;
    }
    if (strcmp(argv[1], "lock") == 0) {
        rc = cmd_lock(ctx, ikm, level);
    } else if (strcmp(argv[1], "spend") == 0 && argc == 9) {
        rc = cmd_spend(ctx, ikm, level, argv + 4);
    }
    pqsb_keys_wipe(&keys);
    secp256k1_context_destroy(ctx);
    if (rc != 0) {
        fprintf(stderr, "pqsb_tool: failed\n");
    }
    return rc;
}
