#include "funding.h"

#include <string.h>

#include <mbedtls/sha256.h>

#include "hash.h"
#include "pqsb.h"

/* Consensus limit on a serialized transaction: one block of witness-free weight. */
#define TX_MAX_LEN 4000000u
#define MIN_INPUT_LEN 41u
#define MIN_OUTPUT_LEN 9u

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
    int failed;
} reader;

static size_t remaining(const reader *r) {
    return r->len - r->pos;
}

static void skip(reader *r, uint64_t n) {
    if (r->failed || n > remaining(r)) {
        r->failed = 1;
        return;
    }
    r->pos += (size_t)n;
}

static uint64_t read_le(reader *r, unsigned bytes) {
    uint64_t v = 0;
    unsigned i;
    if (r->failed || bytes > remaining(r)) {
        r->failed = 1;
        return 0;
    }
    for (i = 0; i < bytes; i++) {
        v |= (uint64_t)r->data[r->pos + i] << (8 * i);
    }
    r->pos += bytes;
    return v;
}

/* Bitcoin CompactSize; non-canonical encodings are rejected. */
static uint64_t read_varint(reader *r) {
    uint64_t first = read_le(r, 1);
    uint64_t v;
    if (first < 0xfd) {
        return first;
    }
    if (first == 0xfd) {
        v = read_le(r, 2);
        if (v < 0xfd) {
            r->failed = 1;
        }
        return v;
    }
    if (first == 0xfe) {
        v = read_le(r, 4);
        if (v <= 0xffff) {
            r->failed = 1;
        }
        return v;
    }
    v = read_le(r, 8);
    if (v <= 0xffffffffu) {
        r->failed = 1;
    }
    return v;
}

static void skip_inputs(reader *r, uint64_t count) {
    uint64_t i;
    if (count == 0 || count > remaining(r) / MIN_INPUT_LEN) {
        r->failed = 1;
        return;
    }
    for (i = 0; i < count && !r->failed; i++) {
        skip(r, 36);
        skip(r, read_varint(r));
        skip(r, 4);
    }
}

static void read_outputs(reader *r, uint64_t count, uint32_t vout, pqsb_funding_output *out) {
    uint64_t i;
    if (count == 0 || count > remaining(r) / MIN_OUTPUT_LEN || vout >= count) {
        r->failed = 1;
        return;
    }
    for (i = 0; i < count && !r->failed; i++) {
        uint64_t value = read_le(r, 8);
        uint64_t script_len = read_varint(r);
        size_t script_pos = r->pos;
        skip(r, script_len);
        if (!r->failed && i == vout) {
            out->value = value;
            out->script = r->data + script_pos;
            out->script_len = (size_t)script_len;
        }
    }
}

static void skip_witnesses(reader *r, uint64_t inputs) {
    uint64_t i;
    for (i = 0; i < inputs && !r->failed; i++) {
        uint64_t items = read_varint(r);
        uint64_t k;
        if (items > remaining(r)) {
            r->failed = 1;
            return;
        }
        for (k = 0; k < items && !r->failed; k++) {
            skip(r, read_varint(r));
        }
    }
}

/* txid = SHA256d(version || inputs and outputs || locktime): the witness-free form. */
static int hash_txid(const uint8_t *tx, size_t body_start, size_t body_end, size_t locktime_pos,
                     uint8_t txid[32]) {
    mbedtls_sha256_context ctx;
    uint8_t inner[32];
    int rc = PQSB_ERR_INTERNAL;

    mbedtls_sha256_init(&ctx);
    if (mbedtls_sha256_starts(&ctx, 0) == 0 &&
        mbedtls_sha256_update(&ctx, tx, 4) == 0 &&
        mbedtls_sha256_update(&ctx, tx + body_start, body_end - body_start) == 0 &&
        mbedtls_sha256_update(&ctx, tx + locktime_pos, 4) == 0 &&
        mbedtls_sha256_finish(&ctx, inner) == 0) {
        rc = pqsb_sha256(inner, sizeof inner, txid);
    }
    mbedtls_sha256_free(&ctx);
    return rc;
}

int pqsb_funding_read(const uint8_t *tx, size_t len, uint32_t vout, pqsb_funding_output *out) {
    reader r;
    uint64_t inputs;
    size_t body_start;
    size_t body_end;
    size_t locktime_pos;
    int segwit = 0;

    memset(out, 0, sizeof *out);
    if (tx == NULL || len > TX_MAX_LEN) {
        return PQSB_ERR_FUNDING;
    }
    r.data = tx;
    r.len = len;
    r.pos = 0;
    r.failed = 0;

    skip(&r, 4);
    /* BIP144: marker 0x00 and flag 0x01 in place of an input count. */
    if (remaining(&r) >= 2 && tx[r.pos] == 0x00) {
        if (tx[r.pos + 1] != 0x01) {
            return PQSB_ERR_FUNDING;
        }
        segwit = 1;
        skip(&r, 2);
    }
    body_start = r.pos;
    inputs = read_varint(&r);
    skip_inputs(&r, inputs);
    read_outputs(&r, read_varint(&r), vout, out);
    body_end = r.pos;
    if (segwit) {
        skip_witnesses(&r, inputs);
    }
    locktime_pos = r.pos;
    skip(&r, 4);

    if (r.failed || r.pos != len || out->script == NULL ||
        hash_txid(tx, body_start, body_end, locktime_pos, out->txid) != PQSB_OK) {
        memset(out, 0, sizeof *out);
        return PQSB_ERR_FUNDING;
    }
    return PQSB_OK;
}
