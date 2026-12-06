#include "txparse.h"

#include <string.h>

typedef struct {
    const uint8_t *p;
    size_t left;
    int bad;
} reader;

static int hexval(char c) {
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

size_t tp_hex_decode(const char *hex, uint8_t *buf, size_t cap) {
    size_t n = 0;
    while (hex[0] != '\0' && hex[0] != '\n' && hex[0] != '\r') {
        int hi = hexval(hex[0]);
        int lo = hexval(hex[1]);
        if (hi < 0 || lo < 0 || n >= cap) {
            return 0;
        }
        buf[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return n;
}

static const uint8_t *take(reader *r, size_t n) {
    const uint8_t *p = r->p;
    if (r->bad || n > r->left) {
        r->bad = 1;
        return NULL;
    }
    r->p += n;
    r->left -= n;
    return p;
}

static uint64_t le(reader *r, size_t n) {
    const uint8_t *p = take(r, n);
    uint64_t v = 0;
    size_t i;
    if (p == NULL) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        v |= (uint64_t)p[i] << (8 * i);
    }
    return v;
}

static uint64_t varint(reader *r) {
    const uint8_t *p = take(r, 1);
    if (p == NULL) {
        return 0;
    }
    if (*p < 0xfd) {
        return *p;
    }
    if (*p == 0xfd) {
        return le(r, 2);
    }
    if (*p == 0xfe) {
        return le(r, 4);
    }
    return le(r, 8);
}

static tp_slice slice(reader *r) {
    tp_slice s;
    s.len = (size_t)varint(r);
    s.data = take(r, s.len);
    return s;
}

int tp_parse(const uint8_t *raw, size_t len, tp_tx *tx) {
    reader r;
    int segwit = 0;
    size_t i;

    memset(tx, 0, sizeof *tx);
    r.p = raw;
    r.left = len;
    r.bad = 0;

    tx->version = (uint32_t)le(&r, 4);
    if (r.left >= 2 && r.p[0] == 0x00 && r.p[1] == 0x01) {
        segwit = 1;
        take(&r, 2);
    }
    tx->n_in = (size_t)varint(&r);
    if (tx->n_in == 0 || tx->n_in > TP_MAX_IO) {
        return 0;
    }
    for (i = 0; i < tx->n_in; i++) {
        const uint8_t *id = take(&r, 32);
        if (id == NULL) {
            return 0;
        }
        memcpy(tx->in[i].txid, id, 32);
        tx->in[i].vout = (uint32_t)le(&r, 4);
        slice(&r);
        tx->in[i].sequence = (uint32_t)le(&r, 4);
    }
    tx->n_out = (size_t)varint(&r);
    if (tx->n_out == 0 || tx->n_out > TP_MAX_IO) {
        return 0;
    }
    for (i = 0; i < tx->n_out; i++) {
        tx->out[i].value = le(&r, 8);
        tx->out[i].script = slice(&r);
    }
    if (segwit) {
        for (i = 0; i < tx->n_in; i++) {
            size_t k;
            tx->in[i].n_wit = (size_t)varint(&r);
            if (tx->in[i].n_wit > TP_MAX_WIT) {
                return 0;
            }
            for (k = 0; k < tx->in[i].n_wit; k++) {
                tx->in[i].wit[k] = slice(&r);
            }
        }
    }
    tx->locktime = (uint32_t)le(&r, 4);
    return !r.bad && r.left == 0;
}
